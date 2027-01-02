//! `io_uring`, AIO and the calls beside them against the uapi headers.

use crate::common;

use abi::{
    aio, coredump, resolve, rw, uring, Cachestat, CachestatRange, FileHandle, OpenHow, Personality,
};
use common::CheckFile;

fn check(includes: &[&str], fill: impl Fn(&mut CheckFile)) {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, includes);
        fill(&mut file);
        file.check();
    }
}

#[test]
fn values_match_the_headers() {
    let includes = [
        "linux/io_uring.h",
        "linux/aio_abi.h",
        "linux/fs.h",
        "linux/openat2.h",
    ];
    check(&includes, |file| {
        for all in [uring::ALL, aio::ALL, rw::ALL, resolve::ALL] {
            for (name, value) in all {
                file.value(name, *value);
            }
        }
        for (name, op) in uring::Op::ALL {
            file.value(&format!("IORING_OP_{name}"), *op as i64);
        }
        file.value("IORING_OP_LAST", uring::Op::ALL.len() as i64);
    });
}

#[test]
fn core_dump_sockets_match_the_headers() {
    use coredump::{CoredumpAck, CoredumpReq};
    check(&["linux/coredump.h"], |file| {
        for (name, value) in coredump::ALL {
            file.value(name, *value);
        }
        layout!(
            file,
            "struct coredump_req",
            CoredumpReq {
                size,
                size_ack,
                mask
            }
        );
        layout!(
            file,
            "struct coredump_ack",
            CoredumpAck { size, spare, mask }
        );
    });
}

#[test]
fn query_layouts_match_the_headers() {
    use uring::{QueryHeader, QueryOpcodes};
    check(&["linux/io_uring/query.h"], |file| {
        layout!(
            file,
            "struct io_uring_query_hdr",
            QueryHeader {
                next_entry,
                query_data,
                query_op,
                size,
                result
            }
        );
        let ty = "struct io_uring_query_opcode";
        file.size(ty, size_of::<QueryOpcodes>(), align_of::<QueryOpcodes>());
        for (name, offset) in [
            (
                "nr_request_opcodes",
                core::mem::offset_of!(QueryOpcodes, requests),
            ),
            (
                "nr_register_opcodes",
                core::mem::offset_of!(QueryOpcodes, registrations),
            ),
            (
                "feature_flags",
                core::mem::offset_of!(QueryOpcodes, features),
            ),
            (
                "ring_setup_flags",
                core::mem::offset_of!(QueryOpcodes, setup),
            ),
            ("enter_flags", core::mem::offset_of!(QueryOpcodes, enter)),
            ("sqe_flags", core::mem::offset_of!(QueryOpcodes, sqe)),
            (
                "nr_query_opcodes",
                core::mem::offset_of!(QueryOpcodes, queries),
            ),
        ] {
            file.offset(ty, name, offset);
        }
    });
}

#[test]
fn ring_layouts_match_the_headers() {
    use uring::*;
    check(&["linux/io_uring.h"], |file| {
        layout!(
            file,
            "struct io_uring_sqe",
            Sqe {
                opcode,
                flags,
                ioprio,
                fd,
                off,
                addr,
                len,
                user_data,
                buf_index,
                personality,
                file_index,
                addr3,
            }
        );
        file.offset(
            "struct io_uring_sqe",
            "rw_flags",
            std::mem::offset_of!(Sqe, op_flags),
        );
        layout!(
            file,
            "struct io_uring_cqe",
            Cqe {
                user_data,
                res,
                flags
            }
        );
        layout!(
            file,
            "struct io_sqring_offsets",
            SqOffsets {
                head,
                tail,
                ring_mask,
                ring_entries,
                flags,
                dropped,
                array,
                resv1,
                user_addr
            }
        );
        layout!(
            file,
            "struct io_cqring_offsets",
            CqOffsets {
                head,
                tail,
                ring_mask,
                ring_entries,
                overflow,
                cqes,
                flags,
                resv1,
                user_addr
            }
        );
        layout!(
            file,
            "struct io_uring_params",
            Params {
                sq_entries,
                cq_entries,
                flags,
                sq_thread_cpu,
                sq_thread_idle,
                features,
                wq_fd,
                resv,
                sq_off,
                cq_off,
            }
        );
        layout!(
            file,
            "struct io_uring_getevents_arg",
            GeteventsArg {
                sigmask,
                sigmask_sz,
                min_wait_usec,
                ts
            }
        );
        layout!(
            file,
            "struct io_uring_rsrc_update",
            RsrcUpdate { offset, resv, data }
        );
        layout!(
            file,
            "struct io_uring_rsrc_update2",
            RsrcUpdate2 {
                offset,
                resv,
                data,
                tags,
                nr,
                resv2
            }
        );
        layout!(
            file,
            "struct io_uring_rsrc_register",
            RsrcRegister {
                nr,
                flags,
                resv2,
                data,
                tags
            }
        );
        layout!(
            file,
            "struct io_uring_probe",
            Probe {
                last_op,
                ops_len,
                resv,
                resv2
            }
        );
        layout!(
            file,
            "struct io_uring_probe_op",
            ProbeOp {
                op,
                resv,
                flags,
                resv2
            }
        );
        layout!(
            file,
            "struct io_uring_restriction",
            Restriction {
                opcode,
                resv,
                resv2
            }
        );
        layout!(
            file,
            "struct io_uring_clock_register",
            ClockRegister { clockid }
        );
        layout!(
            file,
            "struct io_uring_clone_buffers",
            CloneBuffers {
                src_fd,
                flags,
                src_off,
                dst_off,
                nr,
                pad
            }
        );
        layout!(
            file,
            "struct io_uring_buf",
            Buf {
                addr,
                len,
                bid,
                resv
            }
        );
        layout!(
            file,
            "struct io_uring_buf_reg",
            BufReg {
                ring_addr,
                ring_entries,
                bgid,
                flags,
                min_left,
                resv
            }
        );
        layout!(
            file,
            "struct io_uring_buf_status",
            BufStatus {
                buf_group,
                head,
                resv
            }
        );
        layout!(
            file,
            "struct io_uring_sync_cancel_reg",
            SyncCancelReg {
                addr,
                fd,
                flags,
                timeout,
                opcode,
                pad,
                pad2
            }
        );
        layout!(
            file,
            "struct io_uring_file_index_range",
            FileIndexRange { off, len, resv }
        );
        layout!(
            file,
            "struct io_uring_recvmsg_out",
            RecvmsgOut {
                namelen,
                controllen,
                payloadlen,
                flags
            }
        );
    });
}

#[test]
fn other_layouts_match_the_headers() {
    use aio::{IoEvent, Iocb};
    let includes = [
        "linux/types.h",
        "linux/aio_abi.h",
        "linux/openat2.h",
        "linux/mman.h",
        "linux/fcntl.h",
    ];
    check(&includes, |file| {
        layout!(
            file,
            "struct iocb",
            Iocb {
                aio_data,
                aio_key,
                aio_rw_flags,
                aio_lio_opcode,
                aio_reqprio,
                aio_fildes,
                aio_buf,
                aio_nbytes,
                aio_offset,
                aio_reserved2,
                aio_flags,
                aio_resfd,
            }
        );
        layout!(
            file,
            "struct io_event",
            IoEvent {
                data,
                obj,
                res,
                res2
            }
        );
        layout!(
            file,
            "struct open_how",
            OpenHow {
                flags,
                mode,
                resolve
            }
        );
        layout!(file, "struct cachestat_range", CachestatRange { off, len });
        layout!(
            file,
            "struct cachestat",
            Cachestat {
                nr_cache,
                nr_dirty,
                nr_writeback,
                nr_evicted,
                nr_recently_evicted
            }
        );
    });
    // `struct file_handle` is the C library's, not the headers'.
    assert_eq!(std::mem::size_of::<FileHandle>(), 8);
}
