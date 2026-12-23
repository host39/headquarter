//! Processor time, memory, load, volumes and uptime.
#![expect(unsafe_code, reason = "calls into libSystem")]

use std::ffi::CStr;
use std::mem;
use std::ptr;
use std::sync::OnceLock;
use std::time::Duration;

unsafe extern "C" {
    /// In libSystem; `libc` names it only as deprecated in favor of another crate.
    safe fn mach_host_self() -> libc::mach_port_t;
}

/// Processor time of all processors in ticks. Each counter wraps, so two readings are compared
/// with [`Ticks::since`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticks {
    pub busy: u32,
    pub idle: u32,
}

impl Ticks {
    /// Busy and all ticks since `before`.
    pub fn since(self, before: Self) -> (u64, u64) {
        let busy = u64::from(self.busy.wrapping_sub(before.busy));
        (busy, busy + u64::from(self.idle.wrapping_sub(before.idle)))
    }
}

/// Physical memory in bytes. `used` is what Activity Monitor calls Memory Used: programs, the
/// kernel and compressed memory, without files kept to read again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory {
    pub total: u64,
    pub used: u64,
}

/// A mounted volume of a local disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub path: String,
    pub total: u64,
    pub free: u64,
}

/// The right to ask the kernel about this computer. Each `mach_host_self` counts a new one, so
/// it is asked for once.
fn host() -> libc::mach_port_t {
    static HOST: OnceLock<libc::mach_port_t> = OnceLock::new();
    *HOST.get_or_init(|| mach_host_self())
}

/// Processor time since start.
pub fn ticks() -> Option<Ticks> {
    // User, system, idle, nice.
    let mut ticks = [0_u32; libc::HOST_CPU_LOAD_INFO_COUNT as usize];
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    // SAFETY: `count` names the size of `ticks`, which this flavor fills.
    let result = unsafe {
        libc::host_statistics64(
            host(),
            libc::HOST_CPU_LOAD_INFO,
            ticks.as_mut_ptr().cast(),
            &raw mut count,
        )
    };
    let [user, system, idle, nice] = ticks;
    (result == libc::KERN_SUCCESS).then(|| Ticks {
        busy: user.wrapping_add(system).wrapping_add(nice),
        idle,
    })
}

pub fn memory() -> Option<Memory> {
    // SAFETY: a struct of integers, for which zero is valid.
    let mut pages: libc::vm_statistics64 = unsafe { mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `count` names the size of `pages`, which this flavor fills.
    let result = unsafe {
        libc::host_statistics64(
            host(),
            libc::HOST_VM_INFO64,
            (&raw mut pages).cast(),
            &raw mut count,
        )
    };
    if result != libc::KERN_SUCCESS {
        return None;
    }
    let mut total = 0_u64;
    let mut size = size_of::<u64>();
    // SAFETY: `hw.memsize` is 64 bits, as `size` says.
    let read = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&raw mut total).cast(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    // SAFETY: takes a constant.
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    let programs = pages
        .internal_page_count
        .saturating_sub(pages.purgeable_count);
    let used =
        u64::from(programs) + u64::from(pages.wire_count) + u64::from(pages.compressor_page_count);
    (read == 0).then(|| Memory {
        total,
        used: (used * page).min(total),
    })
}

/// Runnable tasks averaged over a minute.
pub fn load() -> Option<f64> {
    let mut average = 0.0;
    // SAFETY: room for the one value asked for.
    (unsafe { libc::getloadavg(&raw mut average, 1) } == 1).then_some(average)
}

/// Mounted volumes of local disks that Finder shows. The system's own volumes share the space of
/// `/`, and disk images opened from a download are read-only, so both are left out.
pub fn volumes() -> Vec<Volume> {
    // SAFETY: without a buffer the call returns the number of mounted file systems.
    let count = unsafe { libc::getfsstat(ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    // Room for some mounted in between.
    let room = usize::try_from(count).unwrap_or(0) + 4;
    let mut mounts: Vec<libc::statfs> = Vec::with_capacity(room);
    let bytes = i32::try_from(room * size_of::<libc::statfs>()).unwrap_or(0);
    // SAFETY: `mounts` has room for `bytes`. Without waiting, a hung network mount cannot block.
    let count = unsafe { libc::getfsstat(mounts.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    // SAFETY: the call filled that many, at most `room`.
    unsafe { mounts.set_len(usize::try_from(count).unwrap_or(0).min(room)) };
    mounts
        .iter()
        .filter_map(|mount| {
            // SAFETY: the kernel ends the path with a NUL inside its fixed array.
            let path = unsafe { CStr::from_ptr(mount.f_mntonname.as_ptr()) };
            let path = path.to_str().ok()?;
            let is = |flag: i32| mount.f_flags & flag.cast_unsigned() != 0;
            let shown = is(libc::MNT_LOCAL) && !is(libc::MNT_DONTBROWSE);
            let block = u64::from(mount.f_bsize);
            (shown && (path == "/" || !is(libc::MNT_RDONLY)) && mount.f_blocks > 0).then(|| {
                Volume {
                    path: path.to_owned(),
                    total: mount.f_blocks * block,
                    free: mount.f_bavail * block,
                }
            })
        })
        .collect()
}

/// Time since macOS started, sleep included.
pub fn uptime() -> Option<Duration> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid out pointer.
    let read = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut time) };
    (read == 0).then_some(Duration::from_secs(u64::try_from(time.tv_sec).ok()?))
}
