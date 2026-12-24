use strat9_abi::linux::io_uring as u;

#[test]
fn io_uring_constants_match_linux_x86_64_abi() {
    assert_eq!(u::IORING_SETUP_IOPOLL, 1);
    assert_eq!(u::IORING_SETUP_SQPOLL, 2);
    assert_eq!(u::IORING_SETUP_SQ_AFF, 4);
    assert_eq!(u::IORING_ENTER_GETEVENTS, 1);
    assert_eq!(u::IORING_ENTER_SQ_WAKEUP, 2);
    assert_eq!(u::IORING_SQ_NEED_WAKEUP, 1);
    assert_eq!(u::IOSQE_FIXED_FILE, 1);
    assert_eq!(u::IOSQE_IO_DRAIN, 1 << 1);
    assert_eq!(u::IOSQE_IO_LINK, 1 << 2);
    assert_eq!(u::IOSQE_IO_HARDLINK, 1 << 3);
    assert_eq!(u::IOSQE_ASYNC, 1 << 4);
    assert_eq!(u::IOSQE_CQE_SKIP_SUCCESS, 1 << 6);
    assert_eq!(u::IORING_OP_NOP, 0);
    assert_eq!(u::IORING_OP_READV, 1);
    assert_eq!(u::IORING_OP_WRITEV, 2);
    assert_eq!(u::IORING_OP_FSYNC, 3);
    assert_eq!(u::IORING_OP_READ_FIXED, 4);
    assert_eq!(u::IORING_OP_WRITE_FIXED, 5);
    assert_eq!(u::IORING_OP_POLL_ADD, 6);
    assert_eq!(u::IORING_OP_SYNC_FILE_RANGE, 8);
    assert_eq!(u::IORING_OP_SENDMSG, 9);
    assert_eq!(u::IORING_OP_RECVMSG, 10);
    assert_eq!(u::IORING_OP_TIMEOUT, 11);
    assert_eq!(u::IORING_OP_ACCEPT, 13);
    assert_eq!(u::IORING_OP_ASYNC_CANCEL, 14);
    assert_eq!(u::IORING_OP_LINK_TIMEOUT, 15);
    assert_eq!(u::IORING_OP_CONNECT, 16);
    assert_eq!(u::IORING_OP_FALLOCATE, 17);
    assert_eq!(u::IORING_OP_OPENAT, 18);
    assert_eq!(u::IORING_OP_CLOSE, 19);
    assert_eq!(u::IORING_OP_FILES_UPDATE, 20);
    assert_eq!(u::IORING_OP_STATX, 21);
    assert_eq!(u::IORING_OP_READ, 22);
    assert_eq!(u::IORING_OP_WRITE, 23);
    assert_eq!(u::IORING_OP_FADVISE, 24);
    assert_eq!(u::IORING_OP_MADVISE, 25);
    assert_eq!(u::IORING_OP_SEND, 26);
    assert_eq!(u::IORING_OP_RECV, 27);
    assert_eq!(u::IORING_OP_OPENAT2, 28);
    assert_eq!(u::IORING_OP_SPLICE, 30);
    assert_eq!(u::IORING_OP_TEE, 33);
    assert_eq!(u::IORING_OP_SHUTDOWN, 34);
    assert_eq!(u::SPLICE_F_FD_IN_FIXED, 1 << 31);
    assert_eq!(u::IORING_REGISTER_FILES_SKIP, -2);
}
