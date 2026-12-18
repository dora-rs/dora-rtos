//! Autonomous watchdog safety state machine, software clock sync, and snapshot telemetry.

use crate::wire::{
    FLAG_RESET_SEQ, FrameHeader, PORT_SAFE_STOP, PORT_USER_BASE, WDG_CFG_CLEAR_SAFE_STOP_LATCH,
    WDG_CFG_HEARTBEAT_REFRESHES, WDG_CFG_RESET_STATS, WatchdogCfgPayload, WireError,
};

const NS_PER_MS: u64 = 1_000_000;
const NS_PER_US: u64 = 1_000;
/// Maximum allowed downward clock-offset slew (500 ppm = 0.5 ms/s) so a
/// queued/delayed heartbeat cannot drag `clock_offset_ns` backwards and make
/// stale commands look fresh again.
const MAX_CLOCK_DRIFT_DIVISOR: u64 = 2_000;

/// Link operational and safety states tracked autonomously on the RTOS side.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum LinkState {
    #[default]
    Init = 0,
    Online = 1,
    WatchdogSafeStop = 2,
    Recovering = 3,
}

/// Exact 64-byte state snapshot returned on `PORT_STATE_RSP`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct DoraRtosStateSnapshot {
    pub link_state: u32,
    pub watchdog_timeout_ms: u32,
    pub stale_cmd_ms: u32,
    pub valid_frames: u32,
    pub bad_crc_frames: u32,
    pub seq_gaps: u32,
    pub stale_frames: u32,
    pub watchdog_trips: u32,
    pub recoveries: u32,
    pub last_rx_seq: u32,
    pub last_recovery_us: u32,
    pub tick_jitter_max_ns: u32,
    pub rtos_ticks: u64,
    pub tx_drops: u32,
    pub rx_drops: u32,
}

impl DoraRtosStateSnapshot {
    pub const LEN: usize = 64;

    pub fn to_le_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0x00..0x04].copy_from_slice(&self.link_state.to_le_bytes());
        out[0x04..0x08].copy_from_slice(&self.watchdog_timeout_ms.to_le_bytes());
        out[0x08..0x0C].copy_from_slice(&self.stale_cmd_ms.to_le_bytes());
        out[0x0C..0x10].copy_from_slice(&self.valid_frames.to_le_bytes());
        out[0x10..0x14].copy_from_slice(&self.bad_crc_frames.to_le_bytes());
        out[0x14..0x18].copy_from_slice(&self.seq_gaps.to_le_bytes());
        out[0x18..0x1C].copy_from_slice(&self.stale_frames.to_le_bytes());
        out[0x1C..0x20].copy_from_slice(&self.watchdog_trips.to_le_bytes());
        out[0x20..0x24].copy_from_slice(&self.recoveries.to_le_bytes());
        out[0x24..0x28].copy_from_slice(&self.last_rx_seq.to_le_bytes());
        out[0x28..0x2C].copy_from_slice(&self.last_recovery_us.to_le_bytes());
        out[0x2C..0x30].copy_from_slice(&self.tick_jitter_max_ns.to_le_bytes());
        out[0x30..0x38].copy_from_slice(&self.rtos_ticks.to_le_bytes());
        out[0x38..0x3C].copy_from_slice(&self.tx_drops.to_le_bytes());
        out[0x3C..0x40].copy_from_slice(&self.rx_drops.to_le_bytes());
        out
    }

    pub fn from_le_bytes(b: [u8; Self::LEN]) -> Self {
        Self {
            link_state: read_u32_le(&b, 0x00),
            watchdog_timeout_ms: read_u32_le(&b, 0x04),
            stale_cmd_ms: read_u32_le(&b, 0x08),
            valid_frames: read_u32_le(&b, 0x0C),
            bad_crc_frames: read_u32_le(&b, 0x10),
            seq_gaps: read_u32_le(&b, 0x14),
            stale_frames: read_u32_le(&b, 0x18),
            watchdog_trips: read_u32_le(&b, 0x1C),
            recoveries: read_u32_le(&b, 0x20),
            last_rx_seq: read_u32_le(&b, 0x24),
            last_recovery_us: read_u32_le(&b, 0x28),
            tick_jitter_max_ns: read_u32_le(&b, 0x2C),
            rtos_ticks: u64::from_le_bytes([
                b[0x30], b[0x31], b[0x32], b[0x33], b[0x34], b[0x35], b[0x36], b[0x37],
            ]),
            tx_drops: read_u32_le(&b, 0x38),
            rx_drops: read_u32_le(&b, 0x3C),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < Self::LEN {
            return Err(WireError::Truncated);
        }
        if bytes.len() > Self::LEN {
            return Err(WireError::PayloadTooLarge);
        }
        let arr: [u8; Self::LEN] = bytes.try_into().map_err(|_| WireError::Truncated)?;
        Ok(Self::from_le_bytes(arr))
    }
}

#[inline]
fn read_u32_le(b: &[u8; DoraRtosStateSnapshot::LEN], offset: usize) -> u32 {
    u32::from_le_bytes([b[offset], b[offset + 1], b[offset + 2], b[offset + 3]])
}

/// Configuration for [`WatchdogFsm`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WatchdogConfig {
    pub timeout_ms: u32,
    pub stale_cmd_ms: u32,
    pub recovery_frames: u32,
    pub heartbeat_refreshes_watchdog: bool,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 100,
            stale_cmd_ms: 0,
            recovery_frames: 1,
            heartbeat_refreshes_watchdog: false,
        }
    }
}

/// Outcome returned by [`WatchdogFsm::on_valid_frame`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FrameAction {
    DeliverUser,
    SuppressRecovering,
    SuppressLatched,
    DropStale,
    /// Dropped because `seq` was duplicate (`delta == 0`) or regressing
    /// (`delta < 0` in signed 32-bit wrap-around arithmetic) without an
    /// explicit session reset (`FLAG_RESET_SEQ`). Does NOT refresh watchdog.
    DropReplay,
    SystemHandled,
}

/// Autonomous `#![no_std]` watchdog safety state machine.
#[derive(Clone, Debug)]
pub struct WatchdogFsm {
    cfg: WatchdogConfig,
    max_timeout_ms: u32,
    max_stale_cmd_ms: u32,
    min_recovery_frames: u32,
    allow_heartbeat_refresh: bool,
    state: LinkState,
    safe_stop_latched: bool,
    last_refresh_ns: Option<u64>,
    trip_ts_ns: Option<u64>,
    recovery_count: u32,
    clock_synced: bool,
    clock_offset_ns: i64,
    last_clock_sync_ns: u64,
    last_hb_host_ts_ns: u64,
    has_rx_seq: bool,
    last_rx_seq: u32,
    valid_frames: u32,
    bad_crc_frames: u32,
    bad_len_frames: u32,
    seq_gaps: u32,
    stale_frames: u32,
    watchdog_trips: u32,
    recoveries: u32,
    last_recovery_us: u32,
}

impl WatchdogFsm {
    pub fn new(mut cfg: WatchdogConfig) -> Self {
        cfg.recovery_frames = cfg.recovery_frames.max(1);
        let max_timeout_ms = cfg.timeout_ms;
        let max_stale_cmd_ms = cfg.stale_cmd_ms;
        let min_recovery_frames = cfg.recovery_frames;
        let allow_heartbeat_refresh = cfg.heartbeat_refreshes_watchdog;
        Self {
            cfg,
            max_timeout_ms,
            max_stale_cmd_ms,
            min_recovery_frames,
            allow_heartbeat_refresh,
            state: LinkState::Init,
            safe_stop_latched: false,
            last_refresh_ns: None,
            trip_ts_ns: None,
            recovery_count: 0,
            clock_synced: false,
            clock_offset_ns: 0,
            last_clock_sync_ns: 0,
            last_hb_host_ts_ns: 0,
            has_rx_seq: false,
            last_rx_seq: 0,
            valid_frames: 0,
            bad_crc_frames: 0,
            bad_len_frames: 0,
            seq_gaps: 0,
            stale_frames: 0,
            watchdog_trips: 0,
            recoveries: 0,
            last_recovery_us: 0,
        }
    }

    pub fn on_valid_frame(&mut self, hdr: &FrameHeader, now_ns: u64) -> FrameAction {
        self.valid_frames = self.valid_frames.wrapping_add(1);
        let reset_seq = (hdr.flags & FLAG_RESET_SEQ) != 0;

        if hdr.port_id == PORT_SAFE_STOP {
            // Safe-stop is ALWAYS honored immediately regardless of sequence number.
            let _ = self.track_seq(hdr.seq, reset_seq);
            self.on_explicit_safe_stop(now_ns);
            return FrameAction::SystemHandled;
        }

        if !self.track_seq(hdr.seq, reset_seq) {
            // Duplicate or regressing sequence number: never deliver and never
            // refresh the watchdog liveness timer.
            return FrameAction::DropReplay;
        }

        if hdr.port_id < PORT_USER_BASE {
            // Management ports never clear safe_stop_latched (except explicit
            // WDG_CFG_CLEAR_SAFE_STOP_LATCH in apply_watchdog_cfg) or refresh the watchdog.
            return FrameAction::SystemHandled;
        }

        if self.is_stale(hdr.ts_ns, now_ns) {
            self.stale_frames = self.stale_frames.wrapping_add(1);
            return FrameAction::DropStale;
        }

        if self.safe_stop_latched {
            // FLAG_RESET_SEQ only resets sequence baseline; it must never unlatch safe-stop.
            return FrameAction::SuppressLatched;
        }

        if self.refresh_liveness(now_ns) {
            FrameAction::DeliverUser
        } else {
            FrameAction::SuppressRecovering
        }
    }

    pub fn on_bad_crc(&mut self) {
        self.bad_crc_frames = self.bad_crc_frames.wrapping_add(1);
    }

    pub fn on_bad_len(&mut self) {
        self.bad_len_frames = self.bad_len_frames.wrapping_add(1);
    }

    pub fn on_explicit_safe_stop(&mut self, now_ns: u64) -> bool {
        self.safe_stop_latched = true;
        self.recovery_count = 0;
        if self.state != LinkState::WatchdogSafeStop {
            self.state = LinkState::WatchdogSafeStop;
            self.trip_ts_ns = Some(now_ns);
            true
        } else {
            false
        }
    }

    pub fn apply_watchdog_cfg(&mut self, cfg: &WatchdogCfgPayload) {
        if self.max_timeout_ms > 0 {
            // Host may tighten the watchdog timeout, but never disable (0) or loosen
            // past the firmware's configured safety bound (`max_timeout_ms`).
            if cfg.watchdog_timeout_ms > 0 {
                self.cfg.timeout_ms = cfg.watchdog_timeout_ms.min(self.max_timeout_ms);
            }
        } else {
            self.cfg.timeout_ms = cfg.watchdog_timeout_ms;
        }
        if self.max_stale_cmd_ms > 0 {
            // Host may tighten stale-command rejection, but never disable (0) or loosen
            // past the firmware's configured bound (`max_stale_cmd_ms`).
            if cfg.stale_cmd_ms > 0 {
                self.cfg.stale_cmd_ms = cfg.stale_cmd_ms.min(self.max_stale_cmd_ms);
            }
        } else {
            self.cfg.stale_cmd_ms = cfg.stale_cmd_ms;
        }
        if cfg.recovery_frames > 0 {
            // Host may require more consecutive recovery frames, but never fewer than
            // the firmware's configured `min_recovery_frames`.
            self.cfg.recovery_frames = cfg.recovery_frames.max(self.min_recovery_frames);
        }
        // Enabling `heartbeat_refreshes_watchdog` requires explicit firmware opt-in.
        let requested_hb_refresh = (cfg.flags & WDG_CFG_HEARTBEAT_REFRESHES) != 0;
        self.cfg.heartbeat_refreshes_watchdog =
            self.allow_heartbeat_refresh && requested_hb_refresh;

        if (cfg.flags & WDG_CFG_CLEAR_SAFE_STOP_LATCH) != 0 {
            self.safe_stop_latched = false;
        }
        if (cfg.flags & WDG_CFG_RESET_STATS) != 0 {
            self.valid_frames = 0;
            self.bad_crc_frames = 0;
            self.bad_len_frames = 0;
            self.seq_gaps = 0;
            self.stale_frames = 0;
            self.watchdog_trips = 0;
            self.recoveries = 0;
            self.last_recovery_us = 0;
        }
    }

    pub fn on_heartbeat(&mut self, host_ts_ns: u64, local_now_ns: u64) {
        self.on_heartbeat_with_flags(host_ts_ns, local_now_ns, false);
    }

    /// Process a validated heartbeat frame.
    ///
    /// Uses minimum-delay one-way offset filtering (`sample = host_ts_ns - local_now_ns`):
    /// - A prompt heartbeat increases `sample` (less queueing delay) and updates
    ///   `clock_offset_ns` upward immediately (strictly tightening staleness checks).
    /// - A delayed/queued heartbeat lowers `sample` and is slew-limited to at most
    ///   500 ppm (`elapsed_ns / 2000`) downward drift, preventing a delayed heartbeat
    ///   from dragging `clock_offset_ns` backwards and making stale commands look fresh.
    /// - Explicit re-anchoring (`reset_seq`) is only honored while not `Online`
    ///   (e.g. `Init` or `WatchdogSafeStop` after a host reboot).
    pub fn on_heartbeat_with_flags(&mut self, host_ts_ns: u64, local_now_ns: u64, reset_seq: bool) {
        let diff = (host_ts_ns as i128) - (local_now_ns as i128);
        let sample = diff.clamp(i64::MIN as i128, i64::MAX as i128) as i64;

        let reanchor = !self.clock_synced
            || (reset_seq && matches!(self.state, LinkState::Init | LinkState::WatchdogSafeStop));

        if reanchor {
            self.clock_offset_ns = sample;
            self.last_clock_sync_ns = local_now_ns;
            self.last_hb_host_ts_ns = host_ts_ns;
            self.clock_synced = true;
        } else {
            if host_ts_ns <= self.last_hb_host_ts_ns {
                // Out-of-order or duplicate heartbeat timestamp: ignore for clock sync
                // and do not refresh liveness.
                return;
            }
            if sample >= self.clock_offset_ns {
                self.clock_offset_ns = sample;
            } else {
                let elapsed_ns = local_now_ns.saturating_sub(self.last_clock_sync_ns);
                let max_drop = (elapsed_ns / MAX_CLOCK_DRIFT_DIVISOR) as i128;
                let floor = (self.clock_offset_ns as i128).saturating_sub(max_drop);
                self.clock_offset_ns = (sample as i128)
                    .max(floor)
                    .clamp(i64::MIN as i128, i64::MAX as i128)
                    as i64;
            }
            self.last_clock_sync_ns = local_now_ns;
            self.last_hb_host_ts_ns = host_ts_ns;
        }

        if self.cfg.heartbeat_refreshes_watchdog
            && !self.safe_stop_latched
            && !self.is_stale(host_ts_ns, local_now_ns)
        {
            let _ = self.refresh_liveness(local_now_ns);
        }
    }

    pub fn tick(&mut self, now_ns: u64) -> bool {
        if self.cfg.timeout_ms == 0 {
            return false;
        }
        match self.state {
            LinkState::Online | LinkState::Recovering => {
                let Some(last) = self.last_refresh_ns else {
                    return false;
                };
                let timeout_ns = u64::from(self.cfg.timeout_ms).saturating_mul(NS_PER_MS);
                if now_ns.saturating_sub(last) > timeout_ns {
                    self.state = LinkState::WatchdogSafeStop;
                    self.watchdog_trips = self.watchdog_trips.wrapping_add(1);
                    self.trip_ts_ns = Some(now_ns);
                    self.recovery_count = 0;
                    true
                } else {
                    false
                }
            }
            LinkState::Init | LinkState::WatchdogSafeStop => false,
        }
    }

    pub fn snapshot(
        &self,
        rtos_ticks: u64,
        tick_jitter_max_ns: u32,
        tx_drops: u32,
        rx_drops: u32,
    ) -> DoraRtosStateSnapshot {
        DoraRtosStateSnapshot {
            link_state: self.state as u32,
            watchdog_timeout_ms: self.cfg.timeout_ms,
            stale_cmd_ms: self.cfg.stale_cmd_ms,
            valid_frames: self.valid_frames,
            bad_crc_frames: self.bad_crc_frames,
            seq_gaps: self.seq_gaps,
            stale_frames: self.stale_frames,
            watchdog_trips: self.watchdog_trips,
            recoveries: self.recoveries,
            last_rx_seq: self.last_rx_seq,
            last_recovery_us: self.last_recovery_us,
            tick_jitter_max_ns,
            rtos_ticks,
            tx_drops,
            rx_drops,
        }
    }

    pub fn state(&self) -> LinkState {
        self.state
    }

    pub fn is_latched(&self) -> bool {
        self.safe_stop_latched
    }

    pub fn bad_len_frames(&self) -> u32 {
        self.bad_len_frames
    }

    pub fn clock_offset_ns(&self) -> i64 {
        self.clock_offset_ns
    }

    pub fn is_clock_synced(&self) -> bool {
        self.clock_synced
    }

    pub fn max_timeout_ms(&self) -> u32 {
        self.max_timeout_ms
    }

    pub fn max_stale_cmd_ms(&self) -> u32 {
        self.max_stale_cmd_ms
    }

    pub fn min_recovery_frames(&self) -> u32 {
        self.min_recovery_frames
    }

    pub fn allow_heartbeat_refresh(&self) -> bool {
        self.allow_heartbeat_refresh
    }

    /// Controls whether the host is permitted to enable `heartbeat_refreshes_watchdog`
    /// via `PORT_WATCHDOG_CFG`. Setting this to `false` also immediately disables
    /// active heartbeat refresh.
    pub fn set_allow_heartbeat_refresh(&mut self, allow: bool) {
        self.allow_heartbeat_refresh = allow;
        if !allow {
            self.cfg.heartbeat_refreshes_watchdog = false;
        }
    }

    pub fn config(&self) -> &WatchdogConfig {
        &self.cfg
    }

    /// Validate and advance the incoming sequence number using signed 32-bit
    /// half-space wrap-around arithmetic (`delta = seq.wrapping_sub(last) as i32`).
    ///
    /// Returns `true` iff the frame is accepted (`delta > 0`, first frame, or
    /// explicit `FLAG_RESET_SEQ` session reset). Duplicate (`delta == 0`) and
    /// regressing/replayed (`delta < 0`) frames increment `seq_gaps`, leave
    /// `last_rx_seq` unchanged, and return `false`.
    fn track_seq(&mut self, seq: u32, reset_seq: bool) -> bool {
        if !self.has_rx_seq {
            self.last_rx_seq = seq;
            self.has_rx_seq = true;
            return true;
        }
        if reset_seq && (self.state != LinkState::Online || seq != self.last_rx_seq) {
            self.last_rx_seq = seq;
            return true;
        }
        let delta = seq.wrapping_sub(self.last_rx_seq) as i32;
        if delta <= 0 {
            self.seq_gaps = self.seq_gaps.wrapping_add(1);
            return false;
        }
        if delta > 1 {
            self.seq_gaps = self.seq_gaps.wrapping_add(1);
        }
        self.last_rx_seq = seq;
        true
    }

    fn is_stale(&self, frame_ts_ns: u64, local_now_ns: u64) -> bool {
        if !self.clock_synced || self.cfg.stale_cmd_ms == 0 || frame_ts_ns == 0 {
            return false;
        }
        let est_host_now_ns = (local_now_ns as i128) + (self.clock_offset_ns as i128);
        let age_ns = est_host_now_ns - (frame_ts_ns as i128);
        let max_age_ns = i128::from(self.cfg.stale_cmd_ms) * (NS_PER_MS as i128);
        age_ns > max_age_ns
    }

    fn refresh_liveness(&mut self, now_ns: u64) -> bool {
        self.last_refresh_ns = Some(now_ns);
        match self.state {
            LinkState::Init => {
                self.state = LinkState::Online;
                self.recovery_count = 0;
                true
            }
            LinkState::Online => true,
            LinkState::WatchdogSafeStop | LinkState::Recovering => {
                let needed = self.cfg.recovery_frames.max(1);
                self.recovery_count = self.recovery_count.saturating_add(1);
                if self.recovery_count >= needed {
                    self.state = LinkState::Online;
                    self.recovery_count = 0;
                    self.recoveries = self.recoveries.wrapping_add(1);
                    if let Some(trip_ns) = self.trip_ts_ns.take() {
                        let elapsed_us = now_ns.saturating_sub(trip_ns) / NS_PER_US;
                        self.last_recovery_us = u32::try_from(elapsed_us).unwrap_or(u32::MAX);
                    }
                    true
                } else {
                    self.state = LinkState::Recovering;
                    false
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{
        FLAG_HAS_CRC, FLAG_RESET_SEQ, PORT_HEARTBEAT, PORT_SAFE_STOP, PORT_STATE_REQ,
        PORT_USER_BASE, PORT_WATCHDOG_CFG, WDG_CFG_CLEAR_SAFE_STOP_LATCH,
        WDG_CFG_HEARTBEAT_REFRESHES, WDG_CFG_RESET_STATS,
    };

    const MS: u64 = 1_000_000;

    fn user_hdr(seq: u32, flags: u16, ts_ns: u64) -> FrameHeader {
        FrameHeader::new(PORT_USER_BASE, seq, 4, FLAG_HAS_CRC | flags, ts_ns)
    }

    #[test]
    fn state_snapshot_is_64_bytes() {
        assert_eq!(core::mem::size_of::<DoraRtosStateSnapshot>(), 64);
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, link_state),
            0x00
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, watchdog_timeout_ms),
            0x04
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, stale_cmd_ms),
            0x08
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, valid_frames),
            0x0C
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, bad_crc_frames),
            0x10
        );
        assert_eq!(core::mem::offset_of!(DoraRtosStateSnapshot, seq_gaps), 0x14);
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, stale_frames),
            0x18
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, watchdog_trips),
            0x1C
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, recoveries),
            0x20
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, last_rx_seq),
            0x24
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, last_recovery_us),
            0x28
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, tick_jitter_max_ns),
            0x2C
        );
        assert_eq!(
            core::mem::offset_of!(DoraRtosStateSnapshot, rtos_ticks),
            0x30
        );
        assert_eq!(core::mem::offset_of!(DoraRtosStateSnapshot, tx_drops), 0x38);
        assert_eq!(core::mem::offset_of!(DoraRtosStateSnapshot, rx_drops), 0x3C);

        let snap = DoraRtosStateSnapshot {
            link_state: 2,
            watchdog_timeout_ms: 100,
            stale_cmd_ms: 25,
            valid_frames: 42,
            bad_crc_frames: 3,
            seq_gaps: 1,
            stale_frames: 2,
            watchdog_trips: 4,
            recoveries: 3,
            last_rx_seq: 99,
            last_recovery_us: 1234,
            tick_jitter_max_ns: 2960,
            rtos_ticks: 0x1122_3344_5566_7788,
            tx_drops: 5,
            rx_drops: 6,
        };
        let bytes = snap.to_le_bytes();
        assert_eq!(&bytes[0x00..0x04], &2u32.to_le_bytes());
        assert_eq!(&bytes[0x30..0x38], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&bytes[0x3C..0x40], &6u32.to_le_bytes());
        assert_eq!(DoraRtosStateSnapshot::from_le_bytes(bytes), snap);
        assert_eq!(DoraRtosStateSnapshot::decode(&bytes), Ok(snap));
        assert_eq!(
            DoraRtosStateSnapshot::decode(&bytes[..63]),
            Err(WireError::Truncated)
        );
        assert_eq!(
            DoraRtosStateSnapshot::decode(&[0u8; 65]),
            Err(WireError::PayloadTooLarge)
        );
    }

    #[test]
    fn user_port_only_refreshes_watchdog_by_default() {
        let mut fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 100,
            stale_cmd_ms: 0,
            recovery_frames: 1,
            heartbeat_refreshes_watchdog: false,
        });
        assert_eq!(fsm.state(), LinkState::Init);
        assert!(!fsm.tick(500 * MS));
        assert_eq!(fsm.state(), LinkState::Init);

        // Heartbeat and PORT_STATE_REQ do NOT transition INIT -> ONLINE
        let hb_hdr = FrameHeader::new(PORT_HEARTBEAT, 1, 16, FLAG_HAS_CRC, 0);
        assert_eq!(
            fsm.on_valid_frame(&hb_hdr, 100 * MS),
            FrameAction::SystemHandled
        );
        fsm.on_heartbeat(2_000 * MS, 100 * MS);
        let req_hdr = FrameHeader::new(PORT_STATE_REQ, 2, 0, FLAG_HAS_CRC, 0);
        assert_eq!(
            fsm.on_valid_frame(&req_hdr, 110 * MS),
            FrameAction::SystemHandled
        );
        assert_eq!(fsm.state(), LinkState::Init);

        // User port 16 transitions INIT -> ONLINE
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(3, 0, 0), 120 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);

        // Heartbeat and PORT_STATE_REQ at 190ms do NOT prevent 100ms timeout from 120ms
        let hb_hdr2 = FrameHeader::new(PORT_HEARTBEAT, 4, 16, FLAG_HAS_CRC, 0);
        assert_eq!(
            fsm.on_valid_frame(&hb_hdr2, 190 * MS),
            FrameAction::SystemHandled
        );
        fsm.on_heartbeat(2_090 * MS, 190 * MS);
        let req_hdr2 = FrameHeader::new(PORT_STATE_REQ, 5, 0, FLAG_HAS_CRC, 0);
        assert_eq!(
            fsm.on_valid_frame(&req_hdr2, 195 * MS),
            FrameAction::SystemHandled
        );
        assert!(!fsm.tick(220 * MS));
        assert_eq!(fsm.state(), LinkState::Online);

        // Silence > 100ms trips WATCHDOG_SAFE_STOP
        assert!(fsm.tick(220 * MS + 1));
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);
        assert!(!fsm.is_latched());
        assert!(!fsm.tick(250 * MS));

        // PORT_STATE_REQ and Heartbeat while in WATCHDOG_SAFE_STOP leave state == WATCHDOG_SAFE_STOP
        let req_hdr3 = FrameHeader::new(PORT_STATE_REQ, 6, 0, FLAG_HAS_CRC, 0);
        assert_eq!(
            fsm.on_valid_frame(&req_hdr3, 260 * MS),
            FrameAction::SystemHandled
        );
        let hb_hdr3 = FrameHeader::new(PORT_HEARTBEAT, 7, 16, FLAG_HAS_CRC, 0);
        assert_eq!(
            fsm.on_valid_frame(&hb_hdr3, 265 * MS),
            FrameAction::SystemHandled
        );
        fsm.on_heartbeat(2_165 * MS, 265 * MS);
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);

        // Valid user port 16 frame recovers to ONLINE and records last_recovery_us > 0
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(8, 0, 0), 270 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);
        let snap = fsm.snapshot(10, 200, 0, 0);
        assert_eq!(snap.watchdog_trips, 1);
        assert_eq!(snap.recoveries, 1);
        assert!(snap.last_recovery_us > 0);
        assert_eq!(snap.last_recovery_us, 49_999);
    }

    #[test]
    fn explicit_safe_stop_latches_against_reset_seq_until_explicit_clear() {
        let mut fsm = WatchdogFsm::new(WatchdogConfig::default());
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(1, 0, 0), 10 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);

        // ONLINE -> PORT_SAFE_STOP -> WATCHDOG_SAFE_STOP (latched)
        let stop_hdr = FrameHeader::new(PORT_SAFE_STOP, 2, 0, FLAG_HAS_CRC, 0);
        assert_eq!(
            fsm.on_valid_frame(&stop_hdr, 20 * MS),
            FrameAction::SystemHandled
        );
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);
        assert!(fsm.is_latched());
        assert!(!fsm.on_explicit_safe_stop(25 * MS));

        // Normal user port 16 frame -> SuppressLatched, stays WATCHDOG_SAFE_STOP
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(3, 0, 0), 30 * MS),
            FrameAction::SuppressLatched
        );
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);
        assert!(fsm.is_latched());

        // Management frame with FLAG_RESET_SEQ resets rx_seq only; does NOT clear latch
        let cfg_reset_hdr =
            FrameHeader::new(PORT_WATCHDOG_CFG, 100, 16, FLAG_HAS_CRC | FLAG_RESET_SEQ, 0);
        assert_eq!(
            fsm.on_valid_frame(&cfg_reset_hdr, 35 * MS),
            FrameAction::SystemHandled
        );
        assert!(fsm.is_latched());
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);
        assert_eq!(fsm.snapshot(0, 0, 0, 0).last_rx_seq, 100);
        assert_eq!(fsm.snapshot(0, 0, 0, 0).seq_gaps, 0);

        // User port 16 with FLAG_RESET_SEQ resets rx_seq only; still suppressed while latched!
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(1, FLAG_RESET_SEQ, 0), 40 * MS),
            FrameAction::SuppressLatched
        );
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);
        assert!(fsm.is_latched());
        assert_eq!(fsm.snapshot(0, 0, 0, 0).last_rx_seq, 1);
        assert_eq!(fsm.snapshot(0, 0, 0, 0).seq_gaps, 0);

        // Clear ONLY via explicit WDG_CFG_CLEAR_SAFE_STOP_LATCH in PORT_WATCHDOG_CFG
        let cfg_hdr = FrameHeader::new(PORT_WATCHDOG_CFG, 2, 16, FLAG_HAS_CRC, 0);
        assert_eq!(
            fsm.on_valid_frame(&cfg_hdr, 60 * MS),
            FrameAction::SystemHandled
        );
        fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 100,
            stale_cmd_ms: 0,
            flags: WDG_CFG_CLEAR_SAFE_STOP_LATCH,
            recovery_frames: 1,
        });
        assert!(!fsm.is_latched());
        // Management port alone does NOT recover from WATCHDOG_SAFE_STOP
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);

        // Subsequent normal user frame recovers
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(3, 0, 0), 70 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);
    }

    #[test]
    fn recovery_frames_gate_suppresses_until_n_frames() {
        let mut fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 100,
            stale_cmd_ms: 0,
            recovery_frames: 3,
            heartbeat_refreshes_watchdog: false,
        });
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(1, 0, 0), 10 * MS),
            FrameAction::DeliverUser
        );
        assert!(fsm.tick(111 * MS));
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);

        // Frame 1 -> Recovering(SuppressRecovering)
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(2, 0, 0), 120 * MS),
            FrameAction::SuppressRecovering
        );
        assert_eq!(fsm.state(), LinkState::Recovering);
        // Frame 2 -> Recovering(SuppressRecovering)
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(3, 0, 0), 130 * MS),
            FrameAction::SuppressRecovering
        );
        assert_eq!(fsm.state(), LinkState::Recovering);
        // Frame 3 -> Online(DeliverUser)
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(4, 0, 0), 140 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);
        assert_eq!(fsm.snapshot(0, 0, 0, 0).recoveries, 1);

        // Timeout mid-recovery resets recovery_count back to 0
        assert!(fsm.tick(241 * MS));
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(5, 0, 0), 250 * MS),
            FrameAction::SuppressRecovering
        );
        assert_eq!(fsm.state(), LinkState::Recovering);
        assert!(fsm.tick(351 * MS));
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(6, 0, 0), 360 * MS),
            FrameAction::SuppressRecovering
        );
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(7, 0, 0), 370 * MS),
            FrameAction::SuppressRecovering
        );
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(8, 0, 0), 380 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);
        assert_eq!(fsm.snapshot(0, 0, 0, 0).recoveries, 2);
    }

    #[test]
    fn bad_crc_and_stale_timestamp_do_not_refresh_watchdog() {
        let mut fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 100,
            stale_cmd_ms: 20,
            recovery_frames: 1,
            heartbeat_refreshes_watchdog: false,
        });

        // Before first heartbeat clock sync, stale_cmd_ms must NOT drop commands against offset=0
        assert!(!fsm.is_clock_synced());
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(1, 0, MS), 490 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.snapshot(0, 0, 0, 0).stale_frames, 0);

        // Sync clock via PORT_HEARTBEAT(host_ts_ns=1_000ms, local=500ms) -> offset=+500ms
        fsm.on_heartbeat(1_000 * MS, 500 * MS);
        assert!(fsm.is_clock_synced());
        assert_eq!(fsm.clock_offset_ns(), 500 * MS as i64);

        // Fresh frame keeps link Online at local=500ms (est_host=1_000ms, frame.ts=995ms -> 5ms old)
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(2, 0, 995 * MS), 500 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);

        // At local=580ms (est_host=1_080ms), frame with ts_ns 50ms old (1_030ms) > stale_cmd_ms=20ms
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(3, 0, 1_030 * MS), 580 * MS),
            FrameAction::DropStale
        );
        assert_eq!(fsm.snapshot(0, 0, 0, 0).stale_frames, 1);

        // on_bad_crc & on_bad_len do not refresh WDG
        fsm.on_bad_crc();
        fsm.on_bad_len();
        assert_eq!(fsm.snapshot(0, 0, 0, 0).bad_crc_frames, 1);
        assert_eq!(fsm.bad_len_frames(), 1);

        // Still trips at 500ms + 100ms + 1ns because stale/bad_crc/bad_len did not refresh
        assert!(fsm.tick(600 * MS + 1));
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);

        // Recover with ts_ns == 0 ("timestamp unavailable") when stale_cmd_ms > 0
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(4, 0, 0), 620 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);

        // Negative clock offset (host_ts_ns < local_now_ns) on a fresh session
        let mut neg_fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 100,
            stale_cmd_ms: 20,
            recovery_frames: 1,
            heartbeat_refreshes_watchdog: false,
        });
        neg_fsm.on_heartbeat(100 * MS, 1_000 * MS);
        assert_eq!(neg_fsm.clock_offset_ns(), -900 * MS as i64);
        // At local=1_050ms -> est_host=150ms. Frame ts=120ms is 30ms old (> 20ms) -> DropStale
        assert_eq!(
            neg_fsm.on_valid_frame(&user_hdr(5, 0, 120 * MS), 1_050 * MS),
            FrameAction::DropStale
        );
        assert_eq!(neg_fsm.snapshot(0, 0, 0, 0).stale_frames, 1);
        // Fresh frame ts=135ms is 15ms old (<= 20ms) -> DeliverUser
        assert_eq!(
            neg_fsm.on_valid_frame(&user_hdr(6, 0, 135 * MS), 1_050 * MS),
            FrameAction::DeliverUser
        );
    }

    #[test]
    fn seq_gaps_reset_seq_and_watchdog_cfg_options() {
        let mut fsm = WatchdogFsm::new(WatchdogConfig::default());
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(1, 0, 0), 10 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(2, 0, 0), 20 * MS),
            FrameAction::DeliverUser
        );
        // Skip seq 3 -> seq_gaps == 1
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(4, 0, 0), 30 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.snapshot(0, 0, 0, 0).seq_gaps, 1);

        // Sender restarts with FLAG_RESET_SEQ and seq=1 -> no extra gap
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(1, FLAG_RESET_SEQ, 0), 40 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(2, 0, 0), 50 * MS),
            FrameAction::DeliverUser
        );
        let snap = fsm.snapshot(0, 0, 0, 0);
        assert_eq!(snap.seq_gaps, 1);
        assert_eq!(snap.last_rx_seq, 2);

        // Host can tighten timeout (100 -> 40), cannot disable (0), and clamps > max_timeout_ms (500 -> 100)
        assert_eq!(fsm.max_timeout_ms(), 100);
        fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 40,
            stale_cmd_ms: 15,
            flags: WDG_CFG_HEARTBEAT_REFRESHES | WDG_CFG_RESET_STATS,
            recovery_frames: 0,
        });
        let tightened = fsm.snapshot(0, 0, 0, 0);
        assert_eq!(tightened.valid_frames, 0);
        assert_eq!(tightened.seq_gaps, 0);
        assert_eq!(tightened.watchdog_timeout_ms, 40);
        assert_eq!(tightened.stale_cmd_ms, 15);

        // Attempt to disable with timeout=0 -> ignored, timeout remains 40
        fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 0,
            stale_cmd_ms: 15,
            flags: WDG_CFG_HEARTBEAT_REFRESHES,
            recovery_frames: 1,
        });
        assert_eq!(fsm.config().timeout_ms, 40);
        assert!(fsm.tick(100 * MS));
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);

        // Attempt to loosen past firmware max_timeout_ms (500 > 100) -> clamped to 100
        fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 500,
            stale_cmd_ms: 15,
            flags: WDG_CFG_HEARTBEAT_REFRESHES,
            recovery_frames: 1,
        });
        assert_eq!(fsm.config().timeout_ms, 100);

        // Firmware explicitly initialized with timeout_ms=0 has no compiled-in bound
        let mut unbounded_fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 0,
            stale_cmd_ms: 0,
            recovery_frames: 1,
            heartbeat_refreshes_watchdog: false,
        });
        assert_eq!(
            unbounded_fsm.on_valid_frame(&user_hdr(1, 0, 0), 10 * MS),
            FrameAction::DeliverUser
        );
        assert!(!unbounded_fsm.tick(10_000 * MS));
        unbounded_fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 50,
            stale_cmd_ms: 0,
            flags: 0,
            recovery_frames: 1,
        });
        assert_eq!(unbounded_fsm.config().timeout_ms, 50);
        assert!(unbounded_fsm.tick(61 * MS));

        // Heartbeat refreshes watchdog when opted in, unless safe_stop_latched is active
        let mut hb_fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 100,
            stale_cmd_ms: 0,
            recovery_frames: 0, // normalized to 1
            heartbeat_refreshes_watchdog: true,
        });
        assert_eq!(hb_fsm.config().recovery_frames, 1);
        hb_fsm.on_heartbeat(100 * MS, 10 * MS);
        assert_eq!(hb_fsm.state(), LinkState::Online);
        assert!(!hb_fsm.tick(100 * MS));
        hb_fsm.on_heartbeat(190 * MS, 100 * MS);
        assert!(!hb_fsm.tick(150 * MS));
        assert_eq!(hb_fsm.state(), LinkState::Online);

        assert!(hb_fsm.on_explicit_safe_stop(160 * MS));
        hb_fsm.on_heartbeat(260 * MS, 170 * MS);
        assert_eq!(hb_fsm.state(), LinkState::WatchdogSafeStop);
        assert!(hb_fsm.is_latched());
    }

    #[test]
    fn host_cannot_loosen_firmware_stale_recovery_or_heartbeat_bounds() {
        let mut fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 100,
            stale_cmd_ms: 50,
            recovery_frames: 5,
            heartbeat_refreshes_watchdog: false,
        });
        assert_eq!(fsm.max_stale_cmd_ms(), 50);
        assert_eq!(fsm.min_recovery_frames(), 5);
        assert!(!fsm.allow_heartbeat_refresh());

        // Host sends default bridge SafetyConfig (stale_cmd_ms=0, recovery_frames=1, hb_refresh=true):
        // firmware bounds must not be loosened.
        fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 100,
            stale_cmd_ms: 0,
            flags: WDG_CFG_HEARTBEAT_REFRESHES,
            recovery_frames: 1,
        });
        assert_eq!(fsm.config().stale_cmd_ms, 50);
        assert_eq!(fsm.config().recovery_frames, 5);
        assert!(!fsm.config().heartbeat_refreshes_watchdog);

        // Host tries to loosen stale_cmd_ms above 50 -> clamped to 50.
        fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 100,
            stale_cmd_ms: 200,
            flags: WDG_CFG_HEARTBEAT_REFRESHES,
            recovery_frames: 3,
        });
        assert_eq!(fsm.config().stale_cmd_ms, 50);
        assert_eq!(fsm.config().recovery_frames, 5);
        assert!(!fsm.config().heartbeat_refreshes_watchdog);

        // Host tightens stale_cmd_ms (50 -> 20) and recovery_frames (5 -> 8) -> allowed.
        fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 80,
            stale_cmd_ms: 20,
            flags: 0,
            recovery_frames: 8,
        });
        assert_eq!(fsm.config().timeout_ms, 80);
        assert_eq!(fsm.config().stale_cmd_ms, 20);
        assert_eq!(fsm.config().recovery_frames, 8);

        // Firmware explicitly opts in to allow host-configured heartbeat refresh.
        fsm.set_allow_heartbeat_refresh(true);
        fsm.apply_watchdog_cfg(&WatchdogCfgPayload {
            watchdog_timeout_ms: 80,
            stale_cmd_ms: 20,
            flags: WDG_CFG_HEARTBEAT_REFRESHES,
            recovery_frames: 8,
        });
        assert!(fsm.config().heartbeat_refreshes_watchdog);
    }

    #[test]
    fn delayed_heartbeat_cannot_resurrect_stale_command() {
        let mut fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 100,
            stale_cmd_ms: 50,
            recovery_frames: 1,
            heartbeat_refreshes_watchdog: false,
        });

        // Initial prompt heartbeat at t = 10_000 ms (host == local -> offset = 0).
        fsm.on_heartbeat(10_000 * MS, 10_000 * MS);
        assert_eq!(fsm.clock_offset_ns(), 0);

        // Fresh command at t = 10_010 ms transitions to Online.
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(1, 0, 10_005 * MS), 10_010 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);

        // 1-second-old stale command arrives at t = 11_000 ms -> must be dropped.
        let stale_ts = 10_000 * MS;
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(2, 0, stale_ts), 11_000 * MS),
            FrameAction::DropStale
        );

        // A heartbeat that was queued for 1 second (host_ts = 10_001 ms) finally
        // arrives at local t = 11_001 ms. It must NOT drag clock_offset_ns back
        // by ~1 second.
        fsm.on_heartbeat(10_001 * MS, 11_001 * MS);
        assert!(
            fsm.clock_offset_ns() >= -(MS as i64),
            "delayed heartbeat dragged clock offset too far: {}",
            fsm.clock_offset_ns()
        );

        // Another 1-second-old stale command right after the delayed heartbeat
        // must STILL be rejected as DropStale, never DeliverUser.
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(3, 0, stale_ts), 11_002 * MS),
            FrameAction::DropStale
        );
    }

    #[test]
    fn duplicate_and_regressing_seq_do_not_feed_watchdog_and_wraparound_works() {
        let mut fsm = WatchdogFsm::new(WatchdogConfig {
            timeout_ms: 100,
            stale_cmd_ms: 0,
            recovery_frames: 1,
            heartbeat_refreshes_watchdog: false,
        });

        // First valid command brings link Online at t = 0.
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(10, 0, 0), 0),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);

        // Repeating the exact same seq=10 every 90 ms must NOT feed the 100 ms watchdog.
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(10, 0, 0), 90 * MS),
            FrameAction::DropReplay
        );
        assert!(!fsm.tick(90 * MS));

        // Regressing seq=9 at t = 95 ms must also be dropped without feeding watchdog.
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(9, 0, 0), 95 * MS),
            FrameAction::DropReplay
        );
        // At t = 180 ms (180 ms since last NEW command), watchdog MUST trip!
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(10, 0, 0), 180 * MS),
            FrameAction::DropReplay
        );
        assert!(fsm.tick(180 * MS));
        assert_eq!(fsm.state(), LinkState::WatchdogSafeStop);
        assert_eq!(fsm.snapshot(0, 0, 0, 0).watchdog_trips, 1);

        // u32 wrap-around: explicit session reset to u32::MAX, then seq=0 is accepted
        // cleanly with delta == +1, while regressing back to u32::MAX is DropReplay.
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(u32::MAX, FLAG_RESET_SEQ, 0), 200 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.state(), LinkState::Online);
        let gaps_before = fsm.snapshot(0, 0, 0, 0).seq_gaps;
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(0, 0, 0), 210 * MS),
            FrameAction::DeliverUser
        );
        assert_eq!(fsm.snapshot(0, 0, 0, 0).seq_gaps, gaps_before);
        assert_eq!(
            fsm.on_valid_frame(&user_hdr(u32::MAX, 0, 0), 220 * MS),
            FrameAction::DropReplay
        );
    }
}
