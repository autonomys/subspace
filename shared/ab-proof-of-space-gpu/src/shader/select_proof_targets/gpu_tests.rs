use crate::shader::constants::{
    NUM_CHUNKS, NUM_MATCH_BUCKETS, NUM_S_BUCKETS, REDUCED_MATCHES_COUNT,
};
use crate::shader::find_matches_and_compute_f7::{NUM_ELEMENTS_PER_S_BUCKET, ProofTargets};
use crate::shader::find_proofs::ProofsHost;
use crate::shader::select_proof_targets::WORKGROUP_SIZE;
use crate::shader::select_shader_features_limits;
use crate::shader::types::Position;
use chacha20::ChaCha8Rng;
use futures::executor::block_on;
use rand::prelude::*;
use std::mem::{MaybeUninit, offset_of};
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

fn generate_buckets(
    rng: &mut ChaCha8Rng,
    num_empty_buckets: usize,
) -> (
    Box<[u32; NUM_S_BUCKETS]>,
    Box<[[ProofTargets; NUM_ELEMENTS_PER_S_BUCKET]; NUM_S_BUCKETS]>,
) {
    let mut bucket_sizes = Box::new(array::from_fn::<_, NUM_S_BUCKETS, _>(|_| {
        // Must not be zero, we'll zero some of these later
        rng.random_range(1..=NUM_ELEMENTS_PER_S_BUCKET as u32)
    }));
    bucket_sizes[..num_empty_buckets].fill(0);
    bucket_sizes.shuffle(rng);

    // SAFETY: Contents is `MaybeUninit`
    let mut buckets = unsafe {
        Box::<[[MaybeUninit<ProofTargets>; NUM_ELEMENTS_PER_S_BUCKET]; NUM_S_BUCKETS]>::new_uninit()
            .assume_init()
    };

    for (absolute_position, proof_targets) in buckets.as_flattened_mut().iter_mut().enumerate() {
        proof_targets.write(ProofTargets {
            absolute_position: absolute_position as u32,
            positions: [
                rng.random_range(0..REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS) as u32,
                rng.random_range(0..REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS) as u32,
            ],
        });
    }

    // SAFETY: Just initialized
    let mut buckets = unsafe {
        let ptr = Box::into_raw(buckets);
        Box::from_raw(ptr.cast::<[[ProofTargets; NUM_ELEMENTS_PER_S_BUCKET]; NUM_S_BUCKETS]>())
    };

    for bucket in &mut buckets {
        bucket.shuffle(rng);
    }

    (bucket_sizes, buckets)
}

#[test]
fn select_proof_targets_gpu() {
    let mut rng = ChaCha8Rng::from_seed(Default::default());

    // More proofs than necessary, exactly as many as necessary and fewer
    for num_proofs in [NUM_CHUNKS + 10_000, NUM_CHUNKS, NUM_CHUNKS - 10_000] {
        let (bucket_sizes, buckets) = generate_buckets(&mut rng, NUM_S_BUCKETS - num_proofs);

        let mut found_proofs = [0_u8; NUM_S_BUCKETS / u8::BITS as usize];
        for (s_bucket, &bucket_size) in bucket_sizes.iter().enumerate() {
            found_proofs[s_bucket / u8::BITS as usize] |=
                u8::from(bucket_size > 0) << (s_bucket % u8::BITS as usize);
        }

        let Some((actual_bucket_sizes, actual_proof_targets)) =
            block_on(select_proof_targets(&bucket_sizes, &buckets, &found_proofs))
        else {
            panic!("No compatible device detected, can't run tests");
        };

        // Without gaps, elements for which there are no proofs are left untouched
        let mut expected_proof_targets = vec![[0; 2]; NUM_CHUNKS];
        for (expected, (&bucket_size, bucket)) in expected_proof_targets.iter_mut().zip(
            bucket_sizes
                .iter()
                .zip(buckets.iter())
                .filter(|&(&bucket_size, _bucket)| bucket_size > 0),
        ) {
            *expected = bucket[..bucket_size as usize]
                .iter()
                .min_by_key(|proof_targets| proof_targets.absolute_position)
                .unwrap()
                .positions;
        }

        for (index, (expected, actual)) in expected_proof_targets
            .iter()
            .zip(actual_proof_targets.iter())
            .enumerate()
        {
            assert_eq!(expected, actual, "num_proofs={num_proofs} index={index}");
        }

        // Bucket sizes are zeroed after use
        for (s_bucket, &bucket_size) in actual_bucket_sizes.iter().enumerate() {
            assert_eq!(
                bucket_size, 0,
                "num_proofs={num_proofs} s_bucket={s_bucket}"
            );
        }
    }
}

async fn select_proof_targets(
    bucket_sizes: &[u32; NUM_S_BUCKETS],
    buckets: &[[ProofTargets; NUM_ELEMENTS_PER_S_BUCKET]; NUM_S_BUCKETS],
    found_proofs: &[u8; NUM_S_BUCKETS / u8::BITS as usize],
) -> Option<(Vec<u32>, Vec<[Position; 2]>)> {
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

        let Some(adapter_result) =
            select_proof_targets_adapter(bucket_sizes, buckets, found_proofs, adapter).await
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

async fn select_proof_targets_adapter(
    bucket_sizes: &[u32; NUM_S_BUCKETS],
    buckets: &[[ProofTargets; NUM_ELEMENTS_PER_S_BUCKET]; NUM_S_BUCKETS],
    found_proofs: &[u8; NUM_S_BUCKETS / u8::BITS as usize],
    adapter: Adapter,
) -> Option<(Vec<u32>, Vec<[Position; 2]>)> {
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
                    ty: BufferBindingType::Storage { read_only: false },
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
            zero_initialize_workgroup_memory: true,
        },
        cache: None,
        label: None,
        layout: Some(&pipeline_layout),
        module: &module,
        entry_point: Some("select_proof_targets"),
    });

    let bucket_sizes_host = device.create_buffer(&BufferDescriptor {
        label: None,
        size: size_of_val(bucket_sizes) as BufferAddress,
        usage: BufferUsages::MAP_READ | BufferUsages::COPY_DST,
        mapped_at_creation: false,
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
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
    });

    let buckets_gpu = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        // SAFETY: Initialized bytes of the correct length
        contents: unsafe {
            slice::from_raw_parts(buckets.as_ptr().cast::<u8>(), size_of_val(buckets))
        },
        usage: BufferUsages::STORAGE,
    });

    let proofs_gpu = device.create_buffer(&BufferDescriptor {
        label: None,
        size: size_of::<ProofsHost>() as BufferAddress,
        usage: BufferUsages::STORAGE | BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    queue.write_buffer(
        &proofs_gpu,
        offset_of!(ProofsHost, found_proofs) as BufferAddress,
        found_proofs,
    );

    let proof_targets_host = device.create_buffer(&BufferDescriptor {
        label: None,
        size: size_of::<[[Position; 2]; NUM_CHUNKS]>() as BufferAddress,
        usage: BufferUsages::MAP_READ | BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });

    let proof_targets_gpu = device.create_buffer(&BufferDescriptor {
        label: None,
        size: proof_targets_host.size(),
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
                resource: buckets_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 2,
                resource: proofs_gpu.as_entire_binding(),
            },
            BindGroupEntry {
                binding: 3,
                resource: proof_targets_gpu.as_entire_binding(),
            },
        ],
    });

    let mut encoder = device.create_command_encoder(&CommandEncoderDescriptor { label: None });

    {
        let mut cpass = encoder.begin_compute_pass(&ComputePassDescriptor::default());
        cpass.set_bind_group(0, &bind_group, &[]);
        cpass.set_pipeline(&compute_pipeline);
        cpass.dispatch_workgroups(NUM_S_BUCKETS as u32 / WORKGROUP_SIZE, 1, 1);
    }

    encoder.copy_buffer_to_buffer(
        &bucket_sizes_gpu,
        0,
        &bucket_sizes_host,
        0,
        bucket_sizes_host.size(),
    );
    encoder.map_buffer_on_submit(&bucket_sizes_host, MapMode::Read, .., |r| r.unwrap());

    encoder.copy_buffer_to_buffer(
        &proof_targets_gpu,
        0,
        &proof_targets_host,
        0,
        proof_targets_host.size(),
    );
    encoder.map_buffer_on_submit(&proof_targets_host, MapMode::Read, .., |r| r.unwrap());

    queue.submit([encoder.finish()]);

    device.poll(PollType::wait_indefinitely()).unwrap();

    let bucket_sizes = {
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "The pointer is to correctly initialized and aligned memory"
        )]
        let bucket_sizes_host_ptr = bucket_sizes_host
            .get_mapped_range(..)
            .unwrap()
            .as_ptr()
            .cast::<[u32; NUM_S_BUCKETS]>();
        // SAFETY: The pointer points to correctly initialized and aligned memory
        unsafe { &*bucket_sizes_host_ptr }.to_vec()
    };
    bucket_sizes_host.unmap();

    let proof_targets = {
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "The pointer is to correctly initialized and aligned memory"
        )]
        let proof_targets_host_ptr = proof_targets_host
            .get_mapped_range(..)
            .unwrap()
            .as_ptr()
            .cast::<[[Position; 2]; NUM_CHUNKS]>();
        // SAFETY: The pointer points to correctly initialized and aligned memory
        unsafe { &*proof_targets_host_ptr }.to_vec()
    };
    proof_targets_host.unmap();

    Some((bucket_sizes, proof_targets))
}
