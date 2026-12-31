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
        self, BridgePort, CallFilter, Credentials, Descriptors, File, FurtherOptions, Gone, Group,
        GroupFile, Handles, Interests, Interface, IoRing, KernelFilesystem, Kind, LoopDisk,
        Machine, MappedDisk, MemoryAttributes, MemoryDisk, MemoryFilesystem, MemoryInodes, Names,
        Namespace, NativeQueue, NetlinkSocket, NfsServer, Object, PacketRing, PacketSocket, Pipe,
        Process, RawSocket, SemaphoreWait, SentDatagram, SocketAttributes, SocketFilter, Space,
        TcpSocket, Thread, TunDevice, UdpSocket, UnixSocket, WireguardDevice,
    },
    section::Section,
    Error, Record,
};
use vfs::tmpfs;

use super::{choice, files, process, thread, Made};
use crate::{
    block::{loop_device, mapper, zram},
    cgroup, epoll,
    fs::{nfsd, places},
    inet::{errors::record::error_again, filter, record::check_attributes, Common},
    ipc,
    namespace::uts,
    native::queue::record as native,
    netdev::{
        bridge, known, netlink, packet,
        socket::{Extra, Settings},
        tun, wireguard,
    },
    pidfd, pipe,
    process::seccomp,
    sched::reschedule_if_needed,
    timerfd::TimerFd,
    unix, uring,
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
    each(
        &record.loop_disks,
        LoopDisk::NAME,
        loop_device::record::check,
    )?;
    each(&record.memory_disks, MemoryDisk::NAME, zram::record::check)?;
    each(
        &record.mapped_disks,
        MappedDisk::NAME,
        mapper::record::check,
    )?;
    each(&record.pipes, Pipe::NAME, |left| {
        pipe::Pipe::size_again(left).map(drop)
    })?;
    each(&record.timerfds, parts::TimerFd::NAME, TimerFd::check)?;
    each(&record.interests, Interests::NAME, |left| {
        let mut all = left.interests.iter();
        all.try_for_each(|left| epoll::record::descriptor(left).map(drop))
    })?;
    each(&record.objects, Object::NAME, native::check_memory)?;
    each(&record.native_queues, NativeQueue::NAME, native::check)?;
    each(&record.handles, Handles::NAME, native::check_handles)?;
    each(&record.io_rings, IoRing::NAME, uring::record::check)?;
    check_files(record)?;
    check_sockets(record)?;
    let Machine {
        host_name,
        domain_name,
        ..
    } = &record.machine;
    uts::check(host_name, domain_name).map_err(|why| Error {
        part: Machine::NAME,
        why,
    })?;
    each(&record.namespaces, Namespace::NAME, |left| {
        match &left.kind {
            Kind::Names(Names { host, domain }) => uts::check(host, domain),
            _ => Ok(()),
        }
    })?;
    each(
        &record.semaphore_waits,
        SemaphoreWait::NAME,
        ipc::record::check,
    )?;
    each(
        &record.call_filters,
        CallFilter::NAME,
        seccomp::record::check,
    )?;
    each(&record.interfaces, Interface::NAME, |left| {
        known::check(record, left)
    })?;
    each(&record.tun_devices, TunDevice::NAME, tun::record::check)?;
    each(
        &record.bridge_ports,
        BridgePort::NAME,
        bridge::record::check,
    )?;
    each(
        &record.wireguard_devices,
        WireguardDevice::NAME,
        wireguard::record::check,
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
    })?;
    each(&record.nfs_servers, NfsServer::NAME, nfsd::record::check)
}

/// The same for sockets. Those of TCP and their connections have a check of
/// their own.
fn check_sockets(record: &Record) -> Result<(), Error> {
    each(&record.tcp_sockets, TcpSocket::NAME, |left| {
        Common::arrived(&left.options).map(drop)
    })?;
    each(&record.udp_sockets, UdpSocket::NAME, |left| {
        Common::arrived(&left.options)?;
        error_again(left.error).map(drop)
    })?;
    each(&record.raw_sockets, RawSocket::NAME, |left| {
        Common::arrived(&left.options)?;
        error_again(left.error).map(drop)
    })?;
    each(&record.packet_sockets, PacketSocket::NAME, |left| {
        Settings::arrived(&left.options, None)?;
        error_again(left.error).map(drop)
    })?;
    each(&record.packet_rings, PacketRing::NAME, |left| {
        packet::record::check_ring(left, record)
    })?;
    each(
        &record.netlink_sockets,
        NetlinkSocket::NAME,
        netlink::record::check,
    )?;
    each(&record.unix_sockets, UnixSocket::NAME, unix::record::check)?;
    each(&record.sent_datagrams, SentDatagram::NAME, |left| {
        error_again(left.error).map(drop)
    })?;
    each(
        &record.socket_filters,
        SocketFilter::NAME,
        filter::record::check,
    )?;
    each(&record.socket_attributes, SocketAttributes::NAME, |own| {
        check_attributes(&own.attributes)
    })?;
    each(&record.further_options, FurtherOptions::NAME, |own| {
        Extra::arrived(own).map(drop)
    })
}

fn each<T>(all: &[T], part: &'static str, check: impl Fn(&T) -> Made<()>) -> Result<(), Error> {
    for left in all {
        check(left).map_err(|why| Error { part, why })?;
        reschedule_if_needed();
    }
    Ok(())
}
