use crate::shader::constants::NUM_S_BUCKETS;
use crate::shader::find_proofs::ProofsHost;
use crate::shader::mark_found_proofs::{S_BUCKETS_PER_INVOCATION, WORKGROUP_SIZE};
use crate::shader::select_shader_features_limits;
use chacha20::ChaCha8Rng;
use futures::executor::block_on;
use rand::prelude::*;
use std::mem::offset_of;
use std::{array, slice};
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
fn mark_found_proofs_gpu() {
    let mut rng = ChaCha8Rng::from_seed(Default::default());

    // About a third of s-buckets are empty
    let bucket_sizes = Box::new(array::from_fn::<_, NUM_S_BUCKETS, _>(|_| {
        rng.random_range(0..3_u32)
    }));

    let Some(actual_found_proofs) = block_on(mark_found_proofs(&bucket_sizes)) else {
        panic!("No compatible device detected, can't run tests");
    };

    for (s_bucket, &bucket_size) in bucket_sizes.iter().enumerate() {
        let found_proof = actual_found_proofs[s_bucket / u8::BITS as usize]
            & (1 << (s_bucket % u8::BITS as usize));

        assert_eq!(found_proof != 0, bucket_size > 0, "s_bucket={s_bucket}");
    }
}

async fn mark_found_proofs(
    bucket_sizes: &[u32; NUM_S_BUCKETS],
) -> Option<Box<[u8; NUM_S_BUCKETS / u8::BITS as usize]>> {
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

        let Some(adapter_result) = mark_found_proofs_adapter(bucket_sizes, adapter).await else {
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

async fn mark_found_proofs_adapter(
    bucket_sizes: &[u32; NUM_S_BUCKETS],
    adapter: Adapter,
) -> Option<Box<[u8; NUM_S_BUCKETS / u8::BITS as usize]>> {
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
        entry_point: Some("mark_found_proofs"),
    });

    let bucket_sizes_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(
                bucket_sizes.as_ptr().cast::<u8>(),
                size_of_val(bucket_sizes),
            )
        },
        usage: BufferUsages::STORAGE,
    });

    let found_proofs_host = device.create_buffer(&BufferDescriptor {
        label: None,
        size: size_of::<[u8; NUM_S_BUCKETS / u8::BITS as usize]>() as BufferAddress,
        usage: BufferUsages::MAP_READ | BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });

    let proofs_gpu = device.create_buffer(&BufferDescriptor {
        label: None,
        size: size_of::<ProofsHost>() as BufferAddress,
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });

    let bind_group = device.create_bind_group(&BindGroupDescriptor {
        label: None,
        layout: &bind_group_layout,
        entries: &[
            BindGroupEntry {
                binding: 0,
                resource: bucket_sizes_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 1,
                resource: proofs_gpu.as_entire_binding(),
            },
        ],
    });

    let mut encoder = device.create_command_encoder(&CommandEncoderDescriptor { label: None });

    {
        let mut cpass = encoder.begin_compute_pass(&ComputePassDescriptor::default());
        cpass.set_bind_group(0, &bind_group, &[]);
        cpass.set_pipeline(&compute_pipeline);
        cpass.dispatch_workgroups(
            NUM_S_BUCKETS as u32 / (WORKGROUP_SIZE * S_BUCKETS_PER_INVOCATION),
            1,
            1,
        );
    }

    encoder.copy_buffer_to_buffer(
        &proofs_gpu,
        offset_of!(ProofsHost, found_proofs) as BufferAddress,
        &found_proofs_host,
        0,
        found_proofs_host.size(),
    );
    encoder.map_buffer_on_submit(&found_proofs_host, MapMode::Read, .., |r| r.unwrap());

    queue.submit([encoder.finish()]);

    device.poll(PollType::wait_indefinitely()).unwrap();

    let found_proofs = {
        let found_proofs_host_ptr = found_proofs_host
            .get_mapped_range(..)
            .unwrap()
            .as_ptr()
            .cast::<[u8; NUM_S_BUCKETS / u8::BITS as usize]>();
        // SAFETY: The pointer points to correctly initialized and aligned memory
        Box::new(unsafe { *found_proofs_host_ptr })
    };
    found_proofs_host.unmap();

    Some(found_proofs)
}
