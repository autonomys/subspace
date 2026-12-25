use crate::shader::constants::NUM_CHUNKS;
use crate::shader::hash_proofs::WORKGROUP_SIZE;
use crate::shader::select_shader_features_limits;
use chacha20::ChaCha8Rng;
use futures::executor::block_on;
use rand::prelude::*;
use std::slice;
use subspace_core_primitives::hashes::Blake3Hash;
use subspace_core_primitives::pos::PosProof;
use wgpu::util::{BufferInitDescriptor, DeviceExt};
use wgpu::{
    Adapter, BackendOptions, Backends, BindGroupDescriptor, BindGroupEntry,
    BindGroupLayoutDescriptor, BindGroupLayoutEntry, BindingType, BufferAddress, BufferBindingType,
    BufferDescriptor, BufferUsages, CommandEncoderDescriptor, ComputePassDescriptor,
    ComputePipelineDescriptor, DeviceDescriptor, Instance, InstanceDescriptor, InstanceFlags,
    MapMode, MemoryBudgetThresholds, PipelineCompilationOptions, PipelineLayoutDescriptor,
    PollType, ShaderStages,
};

#[test]
fn hash_proofs_gpu() {
    let mut rng = ChaCha8Rng::from_seed(Default::default());

    let mut proofs = vec![PosProof::default(); NUM_CHUNKS];
    for proof in &mut proofs {
        rng.fill_bytes(proof.as_mut_slice());
    }

    let Some(actual_proof_hashes) = block_on(hash_proofs(&proofs)) else {
        panic!("No compatible device detected, can't run tests");
    };

    assert_eq!(proofs.len(), actual_proof_hashes.len());
    for (index, (proof, actual)) in proofs.iter().zip(&actual_proof_hashes).enumerate() {
        assert_eq!(proof.hash(), *actual, "index={index}");
    }
}

async fn hash_proofs(proofs: &[PosProof]) -> Option<Vec<Blake3Hash>> {
    let backends = Backends::from_env().unwrap_or(Backends::METAL | Backends::VULKAN);
    let instance = Instance::new(InstanceDescriptor {
        backends,
        flags: InstanceFlags::GPU_BASED_VALIDATION.with_env(),
        memory_budget_thresholds: MemoryBudgetThresholds::default(),
        backend_options: BackendOptions::from_env_or_default(),
        display: None,
    });

    let adapters = instance.enumerate_adapters(backends).await;
    let mut result = None;

    for adapter in adapters {
        println!("Testing adapter {:?}", adapter.get_info());

        let Some(adapter_result) = hash_proofs_adapter(proofs, adapter).await else {
            continue;
        };

        match &result {
            Some(result) => {
                assert!(result == &adapter_result);
            }
            None => {
                result.replace(adapter_result);
            }
        }
    }

    result
}

async fn hash_proofs_adapter(proofs: &[PosProof], adapter: Adapter) -> Option<Vec<Blake3Hash>> {
    let (shader, required_features, required_limits) = select_shader_features_limits(&adapter)?;

    let (device, queue) = adapter
        .request_device(&DeviceDescriptor {
            label: None,
            required_features,
            required_limits,
            ..DeviceDescriptor::default()
        })
        .await
        .unwrap();

    let module = device.create_shader_module(shader);

    let bind_group_layout = device.create_bind_group_layout(&BindGroupLayoutDescriptor {
        label: None,
        entries: &[
            BindGroupLayoutEntry {
                binding: 0,
                count: None,
                visibility: ShaderStages::COMPUTE,
                ty: BindingType::Buffer {
                    has_dynamic_offset: false,
                    min_binding_size: None,
                    ty: BufferBindingType::Storage { read_only: true },
                },
            },
            BindGroupLayoutEntry {
                binding: 1,
                count: None,
                visibility: ShaderStages::COMPUTE,
                ty: BindingType::Buffer {
                    has_dynamic_offset: false,
                    min_binding_size: None,
                    ty: BufferBindingType::Storage { read_only: false },
                },
            },
        ],
    });

    let pipeline_layout = device.create_pipeline_layout(&PipelineLayoutDescriptor {
        label: None,
        bind_group_layouts: &[Some(&bind_group_layout)],
        immediate_size: 0,
    });

    let compute_pipeline = device.create_compute_pipeline(&ComputePipelineDescriptor {
        compilation_options: PipelineCompilationOptions {
            constants: &[],
            zero_initialize_workgroup_memory: false,
        },
        cache: None,
        label: None,
        layout: Some(&pipeline_layout),
        module: &module,
        entry_point: Some("hash_proofs"),
    });

    let proofs_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(proofs.as_ptr().cast::<u8>(), size_of_val(proofs))
        },
        usage: BufferUsages::STORAGE,
    });

    let proof_hashes_host = device.create_buffer(&BufferDescriptor {
        label: None,
        size: size_of::<[Blake3Hash; NUM_CHUNKS]>() as BufferAddress,
        usage: BufferUsages::MAP_READ | BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });

    let proof_hashes_gpu = device.create_buffer(&BufferDescriptor {
        label: None,
        size: proof_hashes_host.size(),
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });

    let bind_group = device.create_bind_group(&BindGroupDescriptor {
        label: None,
        layout: &bind_group_layout,
        entries: &[
            BindGroupEntry {
                binding: 0,
                resource: proofs_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 1,
                resource: proof_hashes_gpu.as_entire_binding(),
            },
        ],
    });

    let mut encoder = device.create_command_encoder(&CommandEncoderDescriptor { label: None });

    {
        let mut cpass = encoder.begin_compute_pass(&ComputePassDescriptor::default());
        cpass.set_bind_group(0, &bind_group, &[]);
        cpass.set_pipeline(&compute_pipeline);
        cpass.dispatch_workgroups(NUM_CHUNKS as u32 / WORKGROUP_SIZE, 1, 1);
    }

    encoder.copy_buffer_to_buffer(
        &proof_hashes_gpu,
        0,
        &proof_hashes_host,
        0,
        proof_hashes_host.size(),
    );
    encoder.map_buffer_on_submit(&proof_hashes_host, MapMode::Read, .., |r| r.unwrap());

    queue.submit([encoder.finish()]);

    device.poll(PollType::wait_indefinitely()).unwrap();

    let proof_hashes = {
        let proof_hashes_host_ptr = proof_hashes_host
            .get_mapped_range(..)
            .unwrap()
            .as_ptr()
            .cast::<[Blake3Hash; NUM_CHUNKS]>();
        // SAFETY: The pointer points to correctly initialized and aligned memory
        unsafe { &*proof_hashes_host_ptr }.to_vec()
    };
    proof_hashes_host.unmap();

    Some(proof_hashes)
}
