//! Whether this kernel can make what a record has, asked by the kernel that
//! leaves it. The next one has no way back, so whatever it refuses has to be
//! refused while the programs can still go on.
//!
//! [`Record::check`] sees whether a record fits together, on both sides. What a
//! number in it stands for is known to whoever makes something of it, in one
//! function for both. The calls here have it make that and throw it away.
//!
//! The programs rest meanwhile. So each part is looked at once, and what takes
//! memory can fail.

use handover::{
    parts::{
        self, CallFilter, Credentials, Descriptors, File, Gone, Group, GroupFile, Interests,
        KernelFilesystem, MemoryAttributes, MemoryFilesystem, MemoryInodes, Pipe, Process, Space,
        Thread,
    },
    section::Section,
    Error, Record,
};
use vfs::tmpfs;

use super::{choice, files, process, thread, Made};
use crate::{
    cgroup, epoll, fs::places, pidfd, pipe, process::seccomp, sched::reschedule_if_needed,
    timerfd::TimerFd,
};

/// Fails unless each value in `record`, which fits together, is one that this
/// kernel has something for.
pub fn check(record: &Record) -> Result<(), Error> {
    each(&record.credentials, Credentials::NAME, |left| {
        thread::securebits(left).map(drop)
    })?;
    each(&record.spaces, Space::NAME, |left| choice(left).map(drop))?;
    each(&record.processes, Process::NAME, process::check)?;
    each(&record.threads, Thread::NAME, thread::check)?;
    each(&record.gone, Gone::NAME, pidfd::record::check)?;
    each(&record.descriptors, Descriptors::NAME, files::check_table)?;
    each(&record.files, File::NAME, files::check_file)?;
    each(&record.pipes, Pipe::NAME, |left| {
        pipe::Pipe::size_again(left).map(drop)
    })?;
    each(&record.timerfds, parts::TimerFd::NAME, TimerFd::check)?;
    each(&record.interests, Interests::NAME, |left| {
        let mut all = left.interests.iter();
        all.try_for_each(|left| epoll::record::descriptor(left).map(drop))
    })?;
    check_files(record)?;
    each(
        &record.call_filters,
        CallFilter::NAME,
        seccomp::record::check,
    )
}

/// The same for the files that the record has all of.
fn check_files(record: &Record) -> Result<(), Error> {
    each(
        &record.memory_filesystems,
        MemoryFilesystem::NAME,
        tmpfs::check,
    )?;
    each(&record.memory_inodes, MemoryInodes::NAME, |some| {
        some.inodes.iter().try_for_each(tmpfs::check_inode)
    })?;
    let attributes = tmpfs::check_attributes(&record.memory_attributes);
    attributes.map_err(|why| Error {
        part: MemoryAttributes::NAME,
        why,
    })?;
    each(
        &record.kernel_filesystems,
        KernelFilesystem::NAME,
        places::check,
    )?;
    each(&record.control_groups, Group::NAME, |left| {
        cgroup::files::check(&left.directory)
    })?;
    each(&record.group_files, GroupFile::NAME, |left| {
        cgroup::files::check(&left.inode)
    })
}

fn each<T>(all: &[T], part: &'static str, check: impl Fn(&T) -> Made<()>) -> Result<(), Error> {
    for left in all {
        check(left).map_err(|why| Error { part, why })?;
        reschedule_if_needed();
    }
    Ok(())
}
