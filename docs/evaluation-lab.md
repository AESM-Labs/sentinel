# Evaluation lab: real attack traffic, scored twice

Status: proposal (milestone 1). Nothing here is built yet, apart from the
decision backend for the triage evaluation (`triage_service/decision.py`,
`scripts/evaluate_triage.py --backend decision`). Production triage and the
qwen3.5 integration are unchanged.

[evaluation.md](evaluation.md) measures detection on recorded datasets
(CIC-IDS2017, CTU-13) and a real laptop. This lab adds traffic made on
demand by open source attack tools, in an isolated Docker network, so every
release can rerun the same scenarios and publish what it catches, what it
misses and how the AI judged each alert.

Every scenario is scored twice, and the two are never merged:

- **Detection:** did SentinelAI see the traffic, raise the expected alert,
  and group it correctly?
- **AI triage:** given that alert group, was the model's verdict right?

An IDS can detect an attack and still have its AI call it harmless. That
case must show up as a detection pass and a triage failure.

## What the current evaluation covers, and what it skips

| Part of SentinelAI | `make evaluate` and the dataset replays | `scripts/evaluate_triage.py` | This lab |
|---|---|---|---|
| Live capture (libpcap, the Linux read timeout fix, Redis stream) | Skipped: packets are read from a file and fed straight to the detector | Skipped | Yes |
| Flow tracking and detection rules | Yes, offline | Skipped | Yes |
| Anomaly model | Yes, with `--with-model` | Skipped | Yes |
| Alert grouping as the dashboard groups | Partly, in the triage export scripts | Takes groups as input | Yes |
| AI triage | Skipped | Yes, on exported groups | Yes, on the lab's own groups |
| Traffic made by real tools | No: datasets and a synthetic capture | No | Yes |

## Step one: prove the sensor can see the traffic

A container on a Docker bridge network only receives frames addressed to
it. A sensor placed beside the attacker and victim sees none of their
traffic, so a scenario could "pass" while SentinelAI saw nothing. Measured
on 19 December 2026 (Docker Desktop on macOS, an `--internal` network, the
attacker sending exactly 200 TCP SYN packets with scapy):

| Sensor position | SYN seen (of 200) | RST replies seen (of 200) |
|---|---|---|
| Beside them on the same bridge | 0 | 0 |
| Sharing the victim's network namespace | 200 | 200 |

So visibility is designed, never assumed. Two topologies, chosen per
scenario:

1. **Victim namespace.** The sensor runs with `--network container:victim`
   and sees everything to and from that one victim. Enough for port scans,
   floods, brute force and transfers to a single device.
2. **Sensor as router.** Attacker and victims sit on two internal networks,
   and the sensor container is the gateway between them with forwarding on.
   Needed for anything that touches many devices: network sweeps, lateral
   movement, worm-like spread.

Host capture on macOS can't see Docker's networks at all, so the sensor is
always SentinelAI's Linux capture container (`docker/Dockerfile.capture`),
the same code that ships, not a stand-in sniffer.

**Lab acceptance test, run before every scenario batch:** the attacker
sends a fixed number of marked packets to every victim; the sensor's
packet count for each must match exactly, and the scenario batch doesn't
run if it doesn't. A batch whose visibility check failed is reported as
"not run", never as a pass or a miss.

## The lab

- One Docker Compose project, `lab/`, outside the shipped services.
- Networks created with `internal: true`: no route to the internet, the
  home network or any public system. Tools and their prerequisites are
  installed when the lab images are built, never fetched during a run.
- Containers: attacker, two or more victims (a small web server, an SSH
  server, a file share), generators of ordinary traffic (browsing, DNS,
  updates, a nightly backup between two lab hosts), the sensor, Redis, the
  analyzer, and a model judge that calls Ollama on the host for triage.
- Lab addresses are documentation or private ranges declared as "this
  network" for the run, so the rules treat them as they would a home LAN.
- Nothing in the lab runs against a real network. The lab refuses to start
  if any lab network is not internal.

## Scenarios

Atomic Red Team (MIT) tests are adapted from their command lines, with
attribution, not run through Invoke-AtomicTest. Only tests that put traffic
on the network are useful to a network IDS. Of the techniques checked on
19 December, these qualify on Linux and work offline. The expected columns
are predictions to be measured in milestone 2, not results:

| Technique | Atomic test | Topology | Expected detection | Expected triage |
|---|---|---|---|---|
| T1046 Network service discovery | Port Scan; Port Scan Nmap; nmap port range | Victim namespace | Port scan | Likely an attack (never harmless) |
| T1018 Remote system discovery | Remote System Discovery, sweep (ping sweep) | Sensor as router | Probably none: sweeps are detected on TCP ports, not ICMP | Gap to publish if missed |
| T1071.001 Web protocols | Malicious User Agents, Nix | Victim namespace | None expected: SentinelAI reads headers, not user agents | Known gap |
| T1048.003 Exfiltration, unencrypted | Exfiltration over HTTP; Python3 http.server | Victim namespace | Unusual traffic, if large enough | Worth checking |
| T1048.003 Exfiltration over DNS | Exfiltration over DNS | Victim namespace | None: no DNS rule | Known gap |
| T1105 Ingress tool transfer | rsync, scp, sftp push and pull | Victim namespace | Unusual traffic at most | Likely harmless or worth checking |
| T1571 Non-standard port | Testing usage of uncommonly used port | Victim namespace | None expected | Known gap or harmless |

Left out for now: tests that only run local commands (arp, ip neighbour,
netstat, sudo brute force), tests that need the internet (Cloudflare,
Microsoft and VS Code tunnels), and tests that download tools at run time
(icmp-cnc, frpc, gost) until they are packaged into the lab image.

SentinelAI-specific scenarios, written for the lab: SYN flood, request
flood, distributed flood from many attacker containers, regular check-ins
every 60 s, mass mail to many lab mail servers, a connection to an address
added to a test botnet list, and ordinary traffic with no attack at all.

Later: Caldera (Apache 2.0) for multi-step sequences, whose agents check in
over HTTP; tcpreplay (GPL 3.0) to put saved captures back on the wire;
Suricata (GPL 2.0) as an independent comparison; Infection Monkey (GPL 3.0)
for lateral movement. The GPL tools run beside SentinelAI; none of their
code enters this MIT repository.

## Scenario result format

One JSON object per scenario run, appended to a JSON Lines file:

```json
{
  "scenario": "t1046-port-scan-nmap",
  "attack_technique": "T1046",
  "source": "atomic-red-team T1046 test 2 (MIT), adapted",
  "topology": "victim-namespace",
  "expected": {"detection": ["PORT_SCAN"], "triage": ["likely an attack"], "never": ["likely harmless"]},
  "visibility": {"sent": 200, "seen": 200, "passed": true},
  "traffic": {"packets": 2014, "seconds": 3.2, "pcap": "runs/2026-12-20/t1046-port-scan-nmap.pcap",
              "pcap_sha256": "..."},
  "detection": {"alerts": 3, "rules": ["PORT_SCAN"], "groups": 1, "grouped_as_expected": true,
                "first_alert_after_seconds": 1.4, "result": "pass"},
  "triage": {"backend": "decision", "model": "nemotron-3.5-decision:8b", "digest": "3da74824e8a8",
             "ollama": "0.40.24", "verdict": "likely an attack", "confidence": 0.99, "urgency": 1.7,
             "checklist": {"many_targets": 0.99, "from_internet": 0.02}, "seconds": 7.1, "result": "pass"},
  "sentinelai": {"version": "0.6.5", "commit": "...", "config_sha256": "..."}
}
```

`detection.result` is pass, miss, wrong rule, or not run (the visibility
check failed). `triage.result` is pass, fail, not triaged, or not
applicable. A detection miss is always reported as a detection limitation:
when nothing was detected there is no alert to triage, so the triage result
is not applicable and can never turn a miss into a pass. A triage fail on
an attack that was called harmless is listed first in every report.

AI triage may only add attention. A low-confidence verdict is shown as "Not
sure" only in place of "likely harmless"; low confidence never softens
"likely an attack", and the never-harmless floor for scans, floods and
botnet servers is applied in code after the model, hostnames or not.

## Reports

- **Detection report:** per scenario and per technique, alert or miss, the
  rule that fired, grouping, time to first alert, and false alarms raised
  by the ordinary traffic generators during the run.
- **Triage report:** per alert group the lab produced, verdict, confidence,
  urgency and checklist against the expected verdict; attacks called
  harmless, false alarms called harmless, "not sure" counts, consistency
  over two runs, and latency p50 and p95. Uses the same scoring code as
  `scripts/evaluate_triage.py`.
- **Coverage table** for the public scorecard: one row per technique with
  detection, triage and status (pass, known gap, fail).

## Acceptance criteria for the lab itself

1. The visibility check passes for every topology before any scenario runs.
2. Every lab network is internal, and the lab refuses to start otherwise.
3. Rerunning a scenario from its saved capture gives the same detection
   result.
4. Detection and triage results are stored and reported separately.
5. `scripts/check.sh` and CI pass, and CI never needs the lab, Docker
   images from the lab, or a model.

## Proposed implementation order (milestone 2)

1. `lab/compose.yml` with the victim-namespace topology, the real capture
   container and the visibility check.
2. The scenario runner and result format, with the SentinelAI-specific
   port scan and SYN flood scenarios first.
3. The sensor-as-router topology and the sweep scenarios.
4. The Atomic Red Team scenarios above, with attribution.
5. Lab alert groups fed to `scripts/evaluate_triage.py`, then the coverage
   table.
6. Caldera, then tcpreplay, then Suricata and Infection Monkey.

Building the lab images downloads tools and Python packages (nmap, the
capture image's requirements); that needs the maintainer's go-ahead before
the first build.
