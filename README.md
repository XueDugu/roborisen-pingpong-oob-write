# Out-of-bounds write in RoboRisen PINGPONG robot BLE firmware (v1.0.1.68)

**Vendor**: RoboRisen Co., Ltd. (formerly iRobotFactory), South Korea
**Product**: PINGPONG robot
**Component**: MCU firmware image `pingpong_robot.bin` (v1.0.1.68)
**Firmware SHA-256**: `2f36817457cc2097c8dc73dee679ff5880d5af7e1116427e0f97f6074aaaecc3`
**Base address**: 0x26000
**Class**: CWE-787 / CWE-120 — Out-of-bounds write (memory corruption)
**Attack vector**: Bluetooth Low Energy, adjacent (~10–30 m), unauthenticated
**CVSS 3.1**: `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 8.1 (High)
**Status**: vendor notified (qna@roborisen.com, 2026-12-15); CVE requested via
VulDB CNA — pending
**Reporter**: [XueDugu](https://github.com/XueDugu)

## Vulnerability

The BLE event handler at 0x2EE0C reassembles packet chunks into a fixed
**4096-byte global buffer at 0x20007638**:

```c
memcpy(0x20007638 + write_index, chunk_ptr, chunk_len);   /* sink at 0x2EE3C */
write_index += chunk_len;
...
if (write_index >= 4096) { memset(buffer, 0, 4096); reset state; }  /* AFTER the copy */
```

`write_index` (global at 0x20008660) accumulates attacker-controlled chunk
lengths across multiple BLE writes, and the bounds check / buffer clear runs
only **after** the copy (check-after-write). When the index is near the
buffer end and one more chunk arrives, the copy runs past the buffer into
adjacent RAM.

## Confirmation (against the production firmware image)

The write index accumulates attacker-controlled chunk lengths across
consecutive writes (verified sequence over 17 chunks: 0, 255, 510, ... via
the handler's own accumulation logic). With the index at 4090 and a final
255-byte chunk, the copy at 0x2EE3C reaches **buffer + 4345**:

- out-of-bounds writes span **0x20008638–0x20008730** (buffer + 4096 .. +4160
  and beyond) — i.e. 249 bytes past the declared 4096-byte payload capacity
- this region is the reassembly metadata area and **contains the global
  write-index field itself (0x20008660)** — the attacker bytes overwrite it,
  feeding corrupted state back into subsequent reassembly handling
- the firmware's periodic clear (memset of 5222 bytes covering
  0x20007638..0x20008A5E) resets the region afterwards, bounding persistence

Evidence artifacts: `evidence/dossier_03_run.json` (sink arguments and
out-of-bounds write sequence), `evidence/dossier_03_config.json` (input
configuration), `evidence/dossier_03_run.json` also records the natural
17-chunk accumulation sequence (`dossier_03_enhanced_multichunk.json`).

## Entry point

The chunk stream arrives via the BLE GATT write dispatch; the GATT
characteristic UUID/handle mapping was not extracted — reachability over BLE
is supported by data-flow analysis from the event parser to the sink.

## Impact

Memory corruption in a Bluetooth-reachable firmware context: adjacent RAM
corruption (reassembly control structures and neighboring globals) leads at
minimum to device crash/instability.

## Related (not part of this CVE request)

Firmware v1.0.4.77 contains a similar reassembly copy where only the
per-chunk length is unbounded; overflowing it requires a raised BLE MTU
(configuration-dependent) — recommended as hardening.

## Timeline

| Date | Event |
|---|---|
| 2026-12-15 | Vendor notified (qna@roborisen.com) |
| 2026-12-15 | Public advisory; CVE requested via VulDB CNA — pending |

No firmware update has been published for this product; no firmware images
are released in this advisory.
