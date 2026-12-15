# dora-rtos

Generic embedded RTOS SDK (`#![no_std]` Rust + standalone C99) and Linux host bridge node for mixed-mode **Linux (Dora) + RTOS** robotics deployments.

`dora-rtos` enables deterministic hard real-time control loops and autonomous hardware watchdogs on an isolated RTOS core (AMP / dual-OS on the same SoC such as **RK3588 / RK3576**, or heterogeneous SoCs over OpenAMP `/dev/rpmsg*`) while high-level perception, planning, and AI models run in [Dora](https://github.com/dora-rs/dora) on Linux.

## Repository Layout

| Path | Description |
| --- | --- |
| [`crates/dora-node-rtos`](crates/dora-node-rtos) | `#![no_std]` Rust crate **and** zero-allocation standalone C99 SDK (`c/include/dora_rtos.h`, `c/src/dora_rtos.c`, ~5–8 KB footprint) implementing the 24-byte `DRT1` wire header, CRC-16/CCITT-FALSE, lock-free dual SPSC shared-memory rings, shared log ring, and autonomous watchdog safety FSM. |
| [`crates/dora-rtos-bridge`](crates/dora-rtos-bridge) | Linux Rust host bridge library: YAML configuration & validation, hybrid Arrow ↔ wire codec (`bytes` and declarative `pod` fixed structs/arrays), `RtosTransport` (`loopback`, `shm_ring`, `rpmsg`), host heartbeat/clock-sync, and 21-field `rtos_status` Arrow `StructArray` telemetry. |
| [`crates/dora-rtos-bridge-node`](crates/dora-rtos-bridge-node) | Standalone daemon-spawnable Dora node binary (`dora-rtos-bridge-node`) configured via `DORA_RTOS_CONFIG` (inline YAML) or `DORA_RTOS_CONFIG_PATH`. |
| [`examples/dataflow-loopback.yml`](examples/dataflow-loopback.yml) | Zero-hardware end-to-end loopback dataflow demo + `rtos-bridge-loopback-tester`. |
| [`examples/ok3588-freertos`](examples/ok3588-freertos) | Forlinx OK3588-C (RK3588 Cortex-A55 CPU3 FreeRTOS AMP) reference glue (`rtos_app.c`) and SHM `dataflow.yml`. |
| [`docs/rtos-bridge.md`](docs/rtos-bridge.md) | Architecture, safety & watchdog semantics, and new-board bring-up checklist. |

## Quick Start (Zero-Hardware Loopback)

```bash
cargo test --workspace
dora build examples/dataflow-loopback.yml
dora run examples/dataflow-loopback.yml --stop-after 3s
```

## Using in a Dora Dataflow

```yaml
nodes:
  - id: base-controller
    git: https://github.com/dora-rs/dora-rtos.git
    tag: v0.1.0
    build: cargo build --release -p dora-rtos-bridge-node
    path: target/release/dora-rtos-bridge-node
    env:
      DORA_RTOS_CONFIG: |
        transport:
          kind: shm_ring
          device: /dev/rk3588_amp_shm
          map_size: 2031616
          map_offset: 65536
        safety:
          crc: true
          watchdog_timeout_ms: 100
          safe_stop_on_exit: true
          clear_latch_on_start: true
        status_output: rtos_status
        inputs:
          - dora_id: cmd_vel
            port_id: 16
            encoding: pod
            packed: true
            fields:
              - { name: vx, type: f32 }
              - { name: wz, type: f32 }
        outputs:
          - dora_id: odom_state
            port_id: 17
            encoding: pod
            packed: true
            fields:
              - { name: vx, type: f32 }
              - { name: wz, type: f32 }
              - { name: rtos_ticks, type: u64 }
    inputs:
      cmd_vel: planner/cmd_vel
    outputs:
      - odom_state
      - rtos_status
```

## Supported Transports

- **`shm_ring`**: Lock-free dual-SPSC shared memory (`mmap`) with double-read header snapshots, cold-boot `rtos_boot_epoch` resync, and Linux `F_OFD_SETLK` byte-range locking (verified on Forlinx OK3588-C RK3588 AMP).
- **`rpmsg`**: Non-blocking Linux OpenAMP `/dev/rpmsg*` transport with automatic endpoint reconnect and boot-epoch increment.
- **`loopback`**: In-process `DoraRtosNode` peer for simulation and CI on Linux, macOS, and Windows.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
