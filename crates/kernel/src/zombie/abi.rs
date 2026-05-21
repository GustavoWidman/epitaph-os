pub(crate) fn call(address: u64, argc: u8, args: &[u64; 4]) -> Option<u64> {
    match argc {
        0 => Some(call0(address)),
        1 => Some(call1(address, args[0])),
        2 => Some(call2(address, args[0], args[1])),
        3 => Some(call3(address, args[0], args[1], args[2])),
        4 => Some(call4(address, args[0], args[1], args[2], args[3])),
        _ => None,
    }
}

fn call0(address: u64) -> u64 {
    let function: extern "C" fn() -> u64 = unsafe { core::mem::transmute(address as usize) };
    function()
}

fn call1(address: u64, arg0: u64) -> u64 {
    let function: extern "C" fn(u64) -> u64 = unsafe { core::mem::transmute(address as usize) };
    function(arg0)
}

fn call2(address: u64, arg0: u64, arg1: u64) -> u64 {
    let function: extern "C" fn(u64, u64) -> u64 =
        unsafe { core::mem::transmute(address as usize) };
    function(arg0, arg1)
}

fn call3(address: u64, arg0: u64, arg1: u64, arg2: u64) -> u64 {
    let function: extern "C" fn(u64, u64, u64) -> u64 =
        unsafe { core::mem::transmute(address as usize) };
    function(arg0, arg1, arg2)
}

fn call4(address: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> u64 {
    let function: extern "C" fn(u64, u64, u64, u64) -> u64 =
        unsafe { core::mem::transmute(address as usize) };
    function(arg0, arg1, arg2, arg3)
}
