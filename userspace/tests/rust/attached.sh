#!/bin/sh
set -eu
export MIO_EPITAPH_TCP=1
/tests/echo
/tests/streams
/tests/mio_epitaph
/tests/mio_tcp
/tests/mio_tcp_listener
# The dedicated priority test covers MSG_OOB separately on each kernel.
/tests/mio_tcp_stream --exact --skip priority_event_on_oob_data
