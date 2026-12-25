use crate::shader::constants::{
    NUM_CHUNKS, NUM_MATCH_BUCKETS, REDUCED_MATCHES_COUNT, TABLE_1_SIZE,
};
use crate::shader::find_proofs::WORKGROUP_SIZE;
use crate::shader::find_proofs::cpu_tests::find_proofs_correct;
use crate::shader::select_shader_features_limits;
use crate::shader::types::Position;
use chacha20::ChaCha8Rng;
use futures::executor::block_on;
use rand::prelude::*;
use std::mem::MaybeUninit;
use std::{array, slice};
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

fn generate_positions(
    rng: &mut ChaCha8Rng,
) -> Box<[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS]> {
    // SAFETY: Contents is `MaybeUninit`
    let mut positions = unsafe {
        Box::<[[MaybeUninit<[Position; 2]>; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS]>::new_uninit(
        )
        .assume_init()
    };

    for positions in positions.as_flattened_mut() {
        positions.write([
            rng.random_range(0..REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS) as u32,
            rng.random_range(0..REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS) as u32,
        ]);
    }

    // SAFETY: Just initialized
    unsafe {
        let ptr = Box::into_raw(positions);
        Box::from_raw(ptr.cast::<[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS]>())
    }
}

#[test]
fn find_proofs_gpu() {
    let mut rng = ChaCha8Rng::from_seed(Default::default());

    let mut table_2_positions = generate_positions(&mut rng);
    // Clamp values in the first table to the correct range
    for positions in table_2_positions.as_flattened_mut() {
        positions[0] = positions[0].min(TABLE_1_SIZE - 1);
        positions[1] = positions[1].min(TABLE_1_SIZE - 1);
    }
    let table_3_positions = generate_positions(&mut rng);
    let table_4_positions = generate_positions(&mut rng);
    let table_5_positions = generate_positions(&mut rng);
    let table_6_positions = generate_positions(&mut rng);

    let proof_targets = Box::new(array::from_fn::<_, NUM_CHUNKS, _>(|_| {
        [
            rng.random_range(0..REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS) as u32,
            rng.random_range(0..REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS) as u32,
        ]
    }));

    let Some(actual_proofs) = block_on(find_proofs(
        &table_2_positions,
        &table_3_positions,
        &table_4_positions,
        &table_5_positions,
        &table_6_positions,
        &proof_targets,
    )) else {
        panic!("No compatible device detected, can't run tests");
    };

    let expected_proofs = find_proofs_correct(
        &table_2_positions,
        &table_3_positions,
        &table_4_positions,
        &table_5_positions,
        &table_6_positions,
        &proof_targets,
    );

    assert_eq!(expected_proofs.len(), actual_proofs.len());
    for (index, (expected, actual)) in expected_proofs.iter().zip(actual_proofs.iter()).enumerate()
    {
        assert_eq!(expected, &**actual, "index={index}");
    }
}

async fn find_proofs(
    table_2_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_3_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_4_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_5_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_6_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    proof_targets: &[[Position; 2]; NUM_CHUNKS],
) -> Option<Box<[PosProof; NUM_CHUNKS]>> {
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

        let Some(adapter_result) = find_proofs_adapter(
            table_2_positions,
            table_3_positions,
            table_4_positions,
            table_5_positions,
            table_6_positions,
            proof_targets,
            adapter,
        )
        .await
        else {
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

async fn find_proofs_adapter(
    table_2_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_3_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_4_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_5_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_6_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    proof_targets: &[[Position; 2]; NUM_CHUNKS],
    adapter: Adapter,
) -> Option<Box<[PosProof; NUM_CHUNKS]>> {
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
                    ty: BufferBindingType::Storage { read_only: true },
                },
            },
            BindGroupLayoutEntry {
                binding: 2,
                count: None,
                visibility: ShaderStages::COMPUTE,
                ty: BindingType::Buffer {
                    has_dynamic_offset: false,
                    min_binding_size: None,
                    ty: BufferBindingType::Storage { read_only: true },
                },
            },
            BindGroupLayoutEntry {
                binding: 3,
                count: None,
                visibility: ShaderStages::COMPUTE,
                ty: BindingType::Buffer {
                    has_dynamic_offset: false,
                    min_binding_size: None,
                    ty: BufferBindingType::Storage { read_only: true },
                },
            },
            BindGroupLayoutEntry {
                binding: 4,
                count: None,
                visibility: ShaderStages::COMPUTE,
                ty: BindingType::Buffer {
                    has_dynamic_offset: false,
                    min_binding_size: None,
                    ty: BufferBindingType::Storage { read_only: true },
                },
            },
            BindGroupLayoutEntry {
                binding: 5,
                count: None,
                visibility: ShaderStages::COMPUTE,
                ty: BindingType::Buffer {
                    has_dynamic_offset: false,
                    min_binding_size: None,
                    ty: BufferBindingType::Storage { read_only: true },
                },
            },
            BindGroupLayoutEntry {
                binding: 6,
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
        entry_point: Some("find_proofs"),
    });

    let table_2_positions_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(
                table_2_positions.as_ptr().cast::<u8>(),
                size_of_val(table_2_positions),
            )
        },
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
    });

    let table_3_positions_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(
                table_3_positions.as_ptr().cast::<u8>(),
                size_of_val(table_3_positions),
            )
        },
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
    });

    let table_4_positions_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(
                table_4_positions.as_ptr().cast::<u8>(),
                size_of_val(table_4_positions),
            )
        },
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
    });

    let table_5_positions_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(
                table_5_positions.as_ptr().cast::<u8>(),
                size_of_val(table_5_positions),
            )
        },
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
    });

    let table_6_positions_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(
                table_6_positions.as_ptr().cast::<u8>(),
                size_of_val(table_6_positions),
            )
        },
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
    });

    let proof_targets_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(
                proof_targets.as_ptr().cast::<u8>(),
                size_of_val(proof_targets),
            )
        },
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
    });

    let proofs_host = device.create_buffer(&BufferDescriptor {
        label: None,
        size: size_of::<[PosProof; NUM_CHUNKS]>() as BufferAddress,
        usage: BufferUsages::MAP_READ | BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });

    let proofs_gpu = device.create_buffer(&BufferDescriptor {
        label: None,
        size: proofs_host.size(),
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });

    let bind_group = device.create_bind_group(&BindGroupDescriptor {
        label: None,
        layout: &bind_group_layout,
        entries: &[
            BindGroupEntry {
                binding: 0,
                resource: table_2_positions_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 1,
                resource: table_3_positions_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 2,
                resource: table_4_positions_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 3,
                resource: table_5_positions_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 4,
                resource: table_6_positions_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 5,
                resource: proof_targets_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 6,
                resource: proofs_gpu.as_entire_binding(),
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

    encoder.copy_buffer_to_buffer(&proofs_gpu, 0, &proofs_host, 0, proofs_host.size());

    encoder.map_buffer_on_submit(&proofs_host, MapMode::Read, .., |r| r.unwrap());

    queue.submit([encoder.finish()]);

    device.poll(PollType::wait_indefinitely()).unwrap();

    let proofs = {
        let proofs_host_ptr = proofs_host
            .get_mapped_range(..)
            .unwrap()
            .as_ptr()
            .cast::<[PosProof; NUM_CHUNKS]>();
        // SAFETY: The pointer points to correctly initialized and aligned memory
        let proofs_ref = unsafe { &*proofs_host_ptr };

        // SAFETY: Contents is `MaybeUninit`
        let mut proofs =
            unsafe { Box::<[MaybeUninit<PosProof>; NUM_CHUNKS]>::new_uninit().assume_init() };
        proofs.write_copy_of_slice(proofs_ref);
        // SAFETY: Just initialized
        unsafe {
            let ptr = Box::into_raw(proofs);
            Box::from_raw(ptr.cast::<[PosProof; NUM_CHUNKS]>())
        }
    };
    proofs_host.unmap();

    Some(proofs)
}
