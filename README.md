# LIFE v11

This repository contains the XQUIC implementation of LIFE, the congestion
control algorithm accompanying the paper *Tackling the Dynamism Paradox:
Congestion Control for Ambiguous Signals in LEO Satellite Networks*.

LIFE combines CUBIC-compatible window growth with sender-side loss and RTT
interpretation for rapidly changing LEO paths. The `v11` tag identifies the
source version used for the current paper evaluation.

## Implementation

The main LIFE implementation is located in:

* `src/congestion_control/xqc_life.c` and `xqc_life.h`
* `src/transport/xqc_send_ctl.c` and `xqc_send_ctl.h`
* `src/transport/loss_estimate.c` and `loss_estimate.h`

LIFE is enabled by default through the `XQC_ENABLE_LIFE` CMake option. The
`xqperf` client and server select LIFE with `-c L`.

## Building

LIFE uses the XQUIC build system and requires CMake, BoringSSL or Tongsuo, and
libevent. See the [XQUIC build and API documentation](docs/XQUIC_README.md) for
the complete setup procedure.

## Upstream And License

This implementation is based on [Alibaba XQUIC](https://github.com/alibaba/xquic).
The source is distributed under the [Apache License 2.0](LICENSE).
