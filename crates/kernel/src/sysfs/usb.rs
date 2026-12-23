//! Standard USB attributes. Binary descriptors include the device header
//! followed by the configuration, in the same order as the character file.
use super::file::{File, Read};
use crate::usb::tree::Node;
use ::usb::descriptor::Interface;
use alloc::format;

pub const DEVICE: &[File<Node>] = &[
    File::text("busnum", |n| Ok(format!("{}\n", n.bus))),
    File::text("devnum", |n| Ok(format!("{}\n", n.number))),
    File::text("devpath", |n| Ok(format!("{}\n", n.route))),
    File::text("speed", |n| {
        Ok(if n.rate == 1500 {
            "1.5\n".into()
        } else {
            format!("{}\n", n.rate / 1000)
        })
    }),
    File::text("idVendor", |n| Ok(format!("{:04x}\n", n.id.vendor))),
    File::text("idProduct", |n| Ok(format!("{:04x}\n", n.id.product))),
    File::text("bcdDevice", |n| Ok(format!("{:04x}\n", n.id.revision))),
    File::text("bDeviceClass", |n| Ok(format!("{:02x}\n", n.id.class))),
    File::text("bDeviceSubClass", |n| {
        Ok(format!("{:02x}\n", n.id.subclass))
    }),
    File::text("bDeviceProtocol", |n| {
        Ok(format!("{:02x}\n", n.id.protocol))
    }),
    File::text("bNumConfigurations", |n| {
        Ok(format!("{}\n", n.id.configurations))
    }),
    File::text("bMaxPacketSize0", |n| Ok(format!("{}\n", n.id.packet))),
    File::text("bNumInterfaces", |n| {
        Ok(format!("{:2}\n", n.descriptors[22]))
    }),
    File::text("bConfigurationValue", |n| {
        Ok(format!("{}\n", n.descriptors[23]))
    }),
    File::text("bmAttributes", |n| {
        Ok(format!("{:02x}\n", n.descriptors[25]))
    }),
    File::text("bMaxPower", |n| {
        Ok(format!(
            "{}mA\n",
            u16::from(n.descriptors[26]) * if n.rate >= 5000000 { 8 } else { 2 }
        ))
    }),
    File::text("maxchild", |n| Ok(format!("{}\n", n.ports))),
    File::text("version", |n| {
        Ok(format!(
            "{:2x}.{:02x}\n",
            n.id.version >> 8,
            n.id.version & 255
        ))
    }),
    File::text("manufacturer", |n| Ok(format!("{}\n", n.manufacturer))),
    File::text("product", |n| Ok(format!("{}\n", n.product))),
    File::text("serial", |n| Ok(format!("{}\n", n.serial))),
    File::fixed("authorized", "1\n"),
    File::fixed("configuration", "\n"),
    File::fixed("removable", "unknown\n"),
    File {
        name: "descriptors",
        read: Read::Bytes(
            |n| Ok(n.descriptors.clone()),
            |n| n.descriptors.len() as u64,
        ),
        write: None,
    },
];

pub const INTERFACE: &[File<Interface>] = &[
    File::text("bInterfaceNumber", |i| Ok(format!("{:02x}\n", i.number))),
    File::text("bAlternateSetting", |i| Ok(format!("{:2}\n", i.alternate))),
    File::text("bInterfaceClass", |i| Ok(format!("{:02x}\n", i.class))),
    File::text("bInterfaceSubClass", |i| {
        Ok(format!("{:02x}\n", i.subclass))
    }),
    File::text("bInterfaceProtocol", |i| {
        Ok(format!("{:02x}\n", i.protocol))
    }),
    File::text("bNumEndpoints", |i| Ok(format!("{:02x}\n", i.endpoints))),
    File::fixed("authorized", "1\n"),
    File::fixed("supports_autosuspend", "0\n"),
];
