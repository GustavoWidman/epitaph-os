//! The driver's ring against a device simulated in the test, sharing the
//! areas through host memory, where a bus address is a host address.

use std::alloc::{alloc_zeroed, dealloc, Layout as Alloc};
use std::ptr::NonNull;

use virtio::{
    fill_indirect, need_event, Descriptor, Layout, Segment, SplitQueue, DESC_F_INDIRECT,
    DESC_F_NEXT, DESC_F_WRITE,
};

/// An allocation the test frees on drop.
struct Area {
    ptr: NonNull<u8>,
    layout: Alloc,
}

impl Area {
    fn new(len: usize, align: usize) -> Area {
        let layout = Alloc::from_size_align(len.max(1), align).unwrap();
        let ptr = NonNull::new(unsafe { alloc_zeroed(layout) }).unwrap();
        Area { ptr, layout }
    }
}

impl Drop for Area {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

/// A device that answers each request by writing, into its writable
/// buffers, the bytes of its readable buffers plus one, and that keeps the
/// event index fields as a device does.
struct Device {
    size: u16,
    areas: [Area; 3],
    last_avail: u16,
    used_idx: u16,
    event_index: bool,
    /// How often the device would have interrupted.
    interrupts: usize,
}

impl Device {
    fn new(size: u16, event_index: bool) -> (Device, SplitQueue) {
        let layout = Layout::new(size);
        let areas = [
            Area::new(layout.descriptors, Layout::ALIGN[0]),
            Area::new(layout.available, Layout::ALIGN[1]),
            Area::new(layout.used, Layout::ALIGN[2]),
        ];
        let queue = unsafe {
            SplitQueue::new(
                size,
                areas[0].ptr.cast(),
                areas[1].ptr,
                areas[2].ptr,
                event_index,
            )
        };
        let device = Device {
            size,
            areas,
            last_avail: 0,
            used_idx: 0,
            event_index,
            interrupts: 0,
        };
        (device, queue)
    }

    fn avail(&self, index: usize) -> u16 {
        unsafe {
            self.areas[1]
                .ptr
                .as_ptr()
                .cast::<u16>()
                .add(index)
                .read_volatile()
        }
    }

    fn set_used_u16(&self, offset: usize, value: u16) {
        unsafe {
            self.areas[2]
                .ptr
                .as_ptr()
                .add(offset)
                .cast::<u16>()
                .write_volatile(value)
        }
    }

    fn used_flags(&self, value: u16) {
        self.set_used_u16(0, value);
    }

    /// Asks the driver to notify once its available index passes `event`.
    fn avail_event(&self, event: u16) {
        self.set_used_u16(4 + 8 * usize::from(self.size), event);
    }

    fn descriptor(table: *const Descriptor, index: u16) -> Descriptor {
        unsafe { table.add(usize::from(index)).read_volatile() }
    }

    /// Serves every published request; returns how many.
    fn serve(&mut self) -> usize {
        self.serve_some(usize::MAX)
    }

    /// Serves up to `most` of the published requests; returns how many.
    fn serve_some(&mut self, most: usize) -> usize {
        let avail_idx = self.avail(1);
        let mut served = 0;
        let old_used = self.used_idx;
        while self.last_avail != avail_idx && served < most {
            let head = self.avail(2 + usize::from(self.last_avail % self.size));
            self.last_avail = self.last_avail.wrapping_add(1);
            let written = self.answer(head);
            self.push_used(u32::from(head), written);
            served += 1;
        }
        if self.event_index {
            self.avail_event(self.last_avail);
        }
        if served > 0 {
            let wants = if self.event_index {
                need_event(
                    self.avail(2 + usize::from(self.size)),
                    self.used_idx,
                    old_used,
                )
            } else {
                self.avail(0) & 1 == 0
            };
            self.interrupts += usize::from(wants);
        }
        served
    }

    fn push_used(&mut self, id: u32, len: u32) {
        let element = 4 + 8 * usize::from(self.used_idx % self.size);
        unsafe {
            let base = self.areas[2].ptr.as_ptr();
            base.add(element).cast::<u32>().write_volatile(id);
            base.add(element + 4).cast::<u32>().write_volatile(len);
        }
        self.used_idx = self.used_idx.wrapping_add(1);
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
        self.set_used_u16(2, self.used_idx);
    }

    fn answer(&self, head: u16) -> u32 {
        let mut table = self.areas[0].ptr.as_ptr().cast::<Descriptor>().cast_const();
        let mut descriptor = Self::descriptor(table, head);
        if descriptor.flags & DESC_F_INDIRECT != 0 {
            assert_eq!(descriptor.len as usize % 16, 0);
            table = descriptor.addr as *const Descriptor;
            descriptor = Self::descriptor(table, 0);
        }
        let mut input = Vec::new();
        let mut written = 0;
        loop {
            let buffer = descriptor.addr as *mut u8;
            let len = descriptor.len as usize;
            if descriptor.flags & DESC_F_WRITE == 0 {
                input.extend_from_slice(unsafe { std::slice::from_raw_parts(buffer, len) });
            } else {
                for offset in 0..len {
                    let byte = input
                        .get(written as usize)
                        .map_or(0xee, |b| b.wrapping_add(1));
                    unsafe { buffer.add(offset).write(byte) };
                    written += 1;
                }
            }
            if descriptor.flags & DESC_F_NEXT == 0 {
                return written;
            }
            descriptor = Self::descriptor(table, descriptor.next);
        }
    }
}

fn read(bytes: &[u8]) -> Segment {
    Segment {
        addr: bytes.as_ptr() as u64,
        len: bytes.len() as u32,
        device_writes: false,
    }
}

fn write(bytes: &mut [u8]) -> Segment {
    Segment {
        addr: bytes.as_mut_ptr() as u64,
        len: bytes.len() as u32,
        device_writes: true,
    }
}

#[test]
fn a_chain_goes_out_and_comes_back() {
    let (mut device, mut queue) = Device::new(8, false);
    let request = [1u8, 2, 3];
    let mut reply = [0u8; 3];
    let mut status = [0u8; 1];
    let head = queue
        .add(&[read(&request), write(&mut reply), write(&mut status)])
        .unwrap();
    assert_eq!(queue.free(), 5);
    assert!(queue.publish());
    assert_eq!(queue.pop_used(), None);
    assert_eq!(device.serve(), 1);
    assert_eq!(queue.pop_used(), Some((head, 4)));
    assert_eq!(reply, [2, 3, 4]);
    assert_eq!(status, [0xee]);
    assert_eq!(queue.free(), 8);
    assert_eq!(queue.pop_used(), None);
}

#[test]
fn an_indirect_table_takes_one_descriptor() {
    let (mut device, mut queue) = Device::new(4, false);
    let request = [9u8; 16];
    let mut pages = vec![[0u8; 64]; 20];
    let mut segments = vec![read(&request)];
    segments.extend(pages.iter_mut().map(|page| write(page)));
    let table = Area::new(16 * segments.len(), 16);
    let entries =
        unsafe { std::slice::from_raw_parts_mut(table.ptr.as_ptr().cast(), segments.len()) };
    let len = fill_indirect(entries, &segments);
    let head = queue.add_indirect(table.ptr.as_ptr() as u64, len).unwrap();
    assert_eq!(queue.free(), 3);
    assert_eq!(queue.descriptor(head).flags, DESC_F_INDIRECT);
    queue.publish();
    device.serve();
    assert_eq!(queue.pop_used(), Some((head, 20 * 64)));
    assert_eq!(pages[0][..16], [10; 16]);
    assert_eq!(pages[0][16..], [0xee; 48]);
    assert_eq!(queue.free(), 4);
}

#[test]
fn a_full_queue_refuses_and_recovers() {
    let (mut device, mut queue) = Device::new(4, false);
    let data = [0u8; 8];
    let first = queue.add(&[read(&data), read(&data), read(&data)]).unwrap();
    assert_eq!(queue.add(&[read(&data), read(&data)]), None);
    let second = queue.add(&[read(&data)]).unwrap();
    assert_eq!(queue.add(&[read(&data)]), None);
    assert_eq!(queue.add(&[]), None);
    queue.publish();
    device.serve();
    let mut done = vec![queue.pop_used().unwrap().0, queue.pop_used().unwrap().0];
    done.sort();
    let mut expected = vec![first, second];
    expected.sort();
    assert_eq!(done, expected);
    assert!(queue.add(&[read(&data); 4]).is_some());
}

#[test]
fn indexes_wrap_without_losing_a_request() {
    for event_index in [false, true] {
        let (mut device, mut queue) = Device::new(8, event_index);
        let mut reply = [0u8; 4];
        let mut outstanding = Vec::new();
        for round in 0..70_000u32 {
            let request = round.to_le_bytes();
            let head = queue.add(&[read(&request), write(&mut reply)]).unwrap();
            outstanding.push(head);
            if round % 3 == 2 || queue.free() < 2 {
                queue.publish();
                device.serve();
                while let Some((head, len)) = queue.pop_used() {
                    assert_eq!(len, 4);
                    let at = outstanding.iter().position(|&h| h == head).unwrap();
                    outstanding.swap_remove(at);
                }
                assert!(outstanding.is_empty());
                let expected = round.to_le_bytes().map(|b| b.wrapping_add(1));
                assert_eq!(reply, expected);
            }
        }
        queue.publish();
        device.serve();
        while queue.pop_used().is_some() {}
        assert_eq!(queue.free(), 8);
    }
}

#[test]
fn the_event_index_suppresses_notifications() {
    let (mut device, mut queue) = Device::new(16, true);
    let data = [0u8; 1];
    // A fresh device has asked to hear about index 0, the first request.
    queue.add(&[read(&data)]).unwrap();
    assert!(queue.publish());
    // Until it serves, it wants to hear nothing more.
    queue.add(&[read(&data)]).unwrap();
    assert!(!queue.publish());
    device.serve();
    // Now it waits for index 2: the next batch notifies once.
    queue.add(&[read(&data)]).unwrap();
    queue.add(&[read(&data)]).unwrap();
    assert!(queue.publish());
    queue.add(&[read(&data)]).unwrap();
    assert!(!queue.publish());
}

#[test]
fn the_indices_say_who_is_next() {
    for event_index in [false, true] {
        let (mut device, mut queue) = Device::new(4, event_index);
        let shown = |queue: &SplitQueue| queue.indices().to_string();
        let event = |event: u16| match event_index {
            true => format!(", event {event}"),
            false => String::new(),
        };
        let data = [0u8; 1];
        for _ in 0..2 {
            queue.add(&[read(&data)]).unwrap();
        }
        let wanted = format!("available 0{}, used 0, taken 0", event(0));
        assert_eq!(shown(&queue), wanted, "the device sees none yet");
        queue.publish();
        let wanted = format!("available 2{}, used 0, taken 0", event(0));
        assert_eq!(shown(&queue), wanted, "the device is next");
        device.serve();
        queue.pop_used().unwrap();
        let wanted = format!("available 2{}, used 2, taken 1", event(2));
        assert_eq!(shown(&queue), wanted, "the driver is next");
    }
}

#[test]
fn without_the_event_index_the_flag_suppresses_notifications() {
    let (device, mut queue) = Device::new(4, false);
    let data = [0u8; 1];
    queue.add(&[read(&data)]).unwrap();
    assert!(queue.publish());
    device.used_flags(1);
    queue.add(&[read(&data)]).unwrap();
    assert!(!queue.publish());
}

#[test]
fn interrupts_follow_the_drivers_wish() {
    for event_index in [false, true] {
        let (mut device, mut queue) = Device::new(8, event_index);
        let data = [0u8; 1];
        assert!(!queue.enable_interrupts());
        queue.add(&[read(&data)]).unwrap();
        queue.publish();
        device.serve();
        assert_eq!(device.interrupts, 1);
        queue.disable_interrupts();
        while queue.pop_used().is_some() {}
        queue.add(&[read(&data)]).unwrap();
        queue.publish();
        device.serve();
        // The event index stays behind, or the flag says no.
        assert_eq!(device.interrupts, 1);
        // Re-arming reports the completion that arrived meanwhile.
        assert!(queue.enable_interrupts());
        assert!(queue.pop_used().is_some());
        assert!(!queue.enable_interrupts());
        queue.add(&[read(&data)]).unwrap();
        queue.publish();
        device.serve();
        assert_eq!(device.interrupts, 2);
    }
}

#[test]
fn late_interrupts_come_after_most_of_what_was_sent() {
    // Around the end of the index, too.
    for (before, event_index) in [(0, false), (0, true), (0xfffd, true)] {
        let (mut device, mut queue) = Device::new(8, event_index);
        let data = [0u8; 1];
        let serve = |queue: &mut SplitQueue, count: usize| {
            (0..count).for_each(|_| {
                queue.add(&[read(&data)]).unwrap();
            });
        };
        for _ in 0..before {
            serve(&mut queue, 1);
            queue.publish();
            device.serve();
            queue.pop_used().unwrap();
        }
        serve(&mut queue, 8);
        queue.publish();
        assert!(!queue.enable_late_interrupts());
        device.interrupts = 0;
        assert_eq!(device.serve_some(6), 6);
        assert_eq!(device.interrupts, usize::from(!event_index));
        device.serve_some(1);
        assert_eq!(device.interrupts, 1 + usize::from(!event_index));
        // Seven are used and not taken off: the driver has to look itself.
        assert!(queue.enable_late_interrupts());
        while queue.pop_used().is_some() {}
        // The last one is the first of which it hears.
        assert!(!queue.enable_late_interrupts());
        device.interrupts = 0;
        device.serve_some(1);
        assert_eq!(device.interrupts, 1);
    }
}

#[test]
fn used_elements_the_driver_did_not_send_are_ignored() {
    let (mut device, mut queue) = Device::new(4, false);
    let data = [0u8; 1];
    let head = queue.add(&[read(&data), read(&data)]).unwrap();
    queue.publish();
    device.push_used(77, 1);
    device.push_used(u32::from(head) + 1, 1);
    device.push_used(u32::from(head), 0);
    device.push_used(u32::from(head), 0);
    assert_eq!(queue.pop_used(), Some((head, 0)));
    assert_eq!(queue.pop_used(), None);
    assert_eq!(queue.free(), 4);
}

#[test]
fn need_event_matches_the_specification() {
    // The other side asked to hear once the index passes 5.
    assert!(need_event(5, 6, 5));
    assert!(need_event(5, 7, 3));
    assert!(!need_event(5, 5, 3));
    assert!(!need_event(5, 9, 6));
    assert!(need_event(0xffff, 1, 0xfffe));
    assert!(!need_event(1, 1, 0xfffe));
}
