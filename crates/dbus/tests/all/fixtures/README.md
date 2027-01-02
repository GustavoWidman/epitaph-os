# D-Bus captures

These are the two directions of real exchanges with dbus-broker 37 on
an aarch64 NixOS VM running systemd 262.2. A Unix socket relay recorded
each direction separately, with the client, relay and broker on the same
machine. All clients ran as uid 0.

The client and server files hold the authentication bytes through BEGIN
and the corresponding replies, including the initial NUL and all CRLFs.
The clients were busctl (sd-bus), dbus-send (libdbus) and a Go client
calling Dial, Auth and Hello with godbus v5.2.2.

Each other file is one complete binary message. The relay recorded busctl's
Hello and calls to org.freedesktop.systemd1, and the replies from the bus.

- StartUnit started multi-user.target in replace mode.
- StartTransientUnit created wire-test.slice with Description, CPUAccounting,
  MemoryMax and TasksMax properties and no auxiliary units.
- GetAll read org.freedesktop.systemd1.Unit on multi-user.target.
- dbus-monitor --system --binary recorded the JobRemoved signal for the slice.

The guest printed the frames in base64 with their lengths and SHA-256
digests. The files were decoded and checked against those digests.
