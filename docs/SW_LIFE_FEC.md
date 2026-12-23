# Sliding-Window LIFE-Aware FEC (`XQC_SLIDING_WINDOW_CODE = 13`)

## Architecture Overview

This branch implements a self-contained **Sliding-Window GF(2^8) LIFE-Aware FEC** subsystem (`src/transport/xqc_sw_fec.h`, `src/transport/xqc_sw_fec.c`) designed specifically to resolve the structural limitations of native block-based XQUIC FEC over LEO satellite links:

1. **Cauchy Sliding-Window GF(2^8) Coding**:
   - Protects strictly pure 1-RTT `STREAM` packets (preventing control-frame replay bugs).
   - Appends a compact `SW_SID` (`0xfec7`) trailer frame carrying the monotonic sliding-window sequence number `sw_seq`.
   - Emits `SW_REPAIR` (`0xfec8`) packets using GF(2^8) Cauchy coefficients `1 / ((seed + 1) ^ (idx + 32))`, guaranteeing every square submatrix is invertible.
   - Receiver runs two-stage decoding: fast iterative 1-unknown peeling followed by up-to-6-unknown Gauss-Jordan elimination over GF(2^8) for multi-packet burst recovery.
2. **LIFE State & Queue-Delay Gating**:
   - Hard-gates FEC **off** (0% overhead) during LIFE `PO` (Persistent Overload), congestion flags, or bottleneck queue buildup (`qdelay > 8 ms`), as well as on clean `NC` links (`recent_loss < 0.5%` and `burst == 0`).
   - Adaptively scales sliding-window step (`step = 6 / 8 / 12`, `win_len = 10..12`) during stochastic loss (`SI`) and micro-bursts.
   - Emits **2 linearly-independent Cauchy repairs** at stream `FIN` (`is_fin`) to rescue 2-packet tail bursts in **0-RTT** without PTO.
3. **`SW_RECOVERED` (`0xfec9`) Feedback + ARQ Grace Window**:
   - Receiver piggybacks `SW_RECOVERED` frames onto outgoing 1-RTT ACK packets (without forging QUIC ACK frames or corrupting RTT/LIFE loss estimators).
   - Sender defers ARQ retransmission for covered packets by a short grace window (`min(srtt / 8, 6 ms)`), then suppresses queued ARQ and indirectly acknowledges the original packet upon receiving `SW_RECOVERED`.

## Quick Start (Apply Hooks & Build)

Because the 11 core hook files are kept in a clean, minimal diff (`patches/sw_life_fec_hooks.patch`, +104/-8 lines), apply the patch once after checking out this branch:

```bash
git checkout feature/sliding-window-life-fec
git apply patches/sw_life_fec_hooks.patch

mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release \
  -DXQC_ENABLE_LIFE=ON -DXQC_ENABLE_FEC=ON \
  -DXQC_ENABLE_RSC=ON -DXQC_ENABLE_XOR=ON -DXQC_ENABLE_PKM=ON ..
make -j$(nproc) xqperf_client xqperf_server
```

Run with Sliding-Window LIFE-FEC (`scheme = 13`) and optional stderr telemetry (`XQC_SW_FEC_STATS=1`):

```bash
# Server
XQC_SW_FEC_STATS=1 ./xqperf/xqperf_server -a 127.0.0.1 -p 8443 -c L -C -f -s 65536

# Client
XQC_SW_FEC_STATS=1 ./xqperf/xqperf_client -a 127.0.0.1 -p 8443 -c L -C -G -g \
  --fec_encoder 13 --fec_decoder 13 -s 65536 -n 12
```

## End-to-End Benchmark Results (20 Mbps LEO Link Proxy, 120-pkt Queue, Seed 42)

| Scenario | Scheme | Reqs | Goodput (Mbps) | Mean FCT (ms) | P95 FCT (ms) | SRTT (ms) | FEC Recovered / ARQ Suppressed |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **S1: Clean 4 MB** (50 ms RTT, 0% loss) | Pure LIFE (`NoFEC`) | 1/1 | 17.65 | 1900.9 | 1900.9 | 54.1 | — |
| | Native XOR (`11`) | 1/1 | 15.35 (-12.9%) | 2185.4 | 2185.4 | 71.5 | — |
| | **SW-LIFE-FEC (`13`)** | **1/1** | **17.69 (+0.2%)** | **1896.6** | **1896.6** | **53.5** | 5 / 3 (0.2% repair ratio) |
| **S2: Lossy 4 MB** (50 ms RTT, 3% + 2-pkt burst) | Pure LIFE (`NoFEC`) | 1/1 | 17.28 | 1941.9 | 1941.9 | 53.7 | — |
| | Native XOR / RS | 0/1 | Stalled | — | — | — | — |
| | **SW-LIFE-FEC (`13`)** | **1/1** | **16.92 (-2.1%)** | **1983.4** | **1983.4** | **55.4** | **28 / 28 (100% ARQ sup)** |
| **S3: Short 12x64 KB** (50 ms RTT, 4% + 2-pkt burst) | Pure LIFE (`NoFEC`) | 12/12 | 3.32 | 188.1 | 258.4 | 56.9 | — |
| | Native XOR / RS | 0/12 | Stalled | — | — | — | — |
| | **SW-LIFE-FEC (`13`)** | **12/12** | **5.06 (+52.4%)** | **127.0 (-32.5%)** | **218.2 (-15.6%)** | **68.2** | **37 / 36 (97.3% ARQ sup)** |
| **S4: Short 12x32 KB** (100 ms RTT, 4% + 2-pkt burst) | Pure LIFE (`NoFEC`) | 12/12 | 1.23 | 243.6 | 334.6 | 105.8 | — |
| | **SW-LIFE-FEC (`13`)** | **12/12** | **1.29 (+4.9%)** | **174.9 (-28.2%)** | **230.5 (-31.1%)** | **104.5** | **24 / 22 (91.7% ARQ sup)** |
