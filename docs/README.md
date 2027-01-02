# Documentation

Start with the [project overview](../README.md) for the current findings. Documents below retain their original dates and verdicts; preliminary work and historical status reports are labelled.

> **Note on paths.** On 2 January 2027 the sweep configs moved from the repository root to `configs/sweeps/`. Pre-registrations, results documents and frozen analysis scripts written before then still cite the old root paths, and are deliberately left unedited so the record stays exactly as it was when the data was collected.


## Start here

- [Competition argument](STRIPE-YOUNG-SCIENTIST.md): the September 2026 baseline, evidence and limitations, before the later ack_hold2 results.
- [Integration design](DESIGN.md): the harness interfaces, data model and decisions governing implementation.

## Results

- [Real-server replication](swarm/RESULTS-DEVBOX-REALSERVER-REPLICATION.md): 10,000 connections to an Azure server, with all pre-registered checks passing.
- [Server-flight trailer test](swarm/RESULTS-SRV-TRAILER.md): 100,128 interleaved lab trials; a lost server-flight tail drops from 245 to 29 ms (RTT 20) and 405 to 129 ms (RTT 100) at no loss-free cost; the natural-loss mean benefit was not shown.
- [Population test](swarm/RESULTS-DEVBOX-POPULATION.md): 2,015,104 measured lab trials; the predicted population mean improvement failed.
- [Real-internet survey](swarm/REALNET-MEASUREMENT.md): partial ACK behaviour and induced tail-loss penalties across the top 1,000 sites.
- [First real-server test](swarm/RESULTS-DEVBOX-REALSERVER.md): the initial 800-connection Azure experiment and its pre-registered verdicts.
- [Double-loss test](swarm/RESULTS-DOUBLE-LOSS.md): targeted evidence that ack_hold2 repairs the original ack_hold regression.
- [ack_hold2 confirmation](swarm/RESULTS-ACKHOLD2-CONFIRM.md): a replicated tail-loss benefit, an underpowered double-loss test and a recorded stopping deviation.
- [Final overnight results](swarm/RESULTS-OVERNIGHT-FINAL.md): combined interventions pass per-event tests but fail the population mean prediction.
- [Wave 2 pilot](swarm/PILOT-WAVE2.md): exploratory forced-drop measurements of candidate recovery mechanisms.
- [Realism run](RESULTS-REAL.md): Chrome-like key shares, an RSA certificate chain and bursty loss in 30,000 executions.
- [Six-key-exchange suite](RESULTS-SUITE.md): 60,000 executions comparing browser-size ClientHellos at MTU 1500.
- [Browser-size ClientHellos](RESULTS-BROWSER.md): classical, hybrid and pure ML-KEM comparisons with equal padding.
- [ML-KEM boundary run](RESULTS-KEM.md): pure ML-KEM-768 versus X25519 across the segment boundary in a Lima VM.
- [MTU cliff](RESULTS-CLIFF.md): the post-fix experiment isolating the ClientHello packet boundary, with queries and validity limits.
- [Original full grid](RESULTS-RUN-1.md): the pre-fix baseline; its key-exchange comparison remains unresolved.
- [Recovery-arm worked example](RESULTS-ARMS.md): the pre-registered evaluation of handshake-scoped RTO tuning.
- [Client sentinel prototype](swarm/prelim/PRELIM-SENTINEL.md): preliminary real-internet testing, including a substantial path artifact.
- [Server-flight trailer prototype](swarm/prelim/PRELIM-SRV-TRAILER.md): preliminary lab testing of a separate data segment after the server flight.
- [PQ-sized server initial window](swarm/prelim/PRELIM-IW-FIT.md): preliminary lab test of `iw_fit` (route initcwnd sized to the server flight); removes one RTT on an ML-DSA chain that overflows IW10, with and without `ack_hold2` / `srv_trailer`.
- [Variant-size emulation](swarm/prelim/PRELIM-VARIANT-SIZES.md): preliminary packet-delivery tests using padded ClientHellos; variant cryptography was not implemented.
- [Population analysis output](swarm/overnight/analysis-devbox-population.md): full frozen-script results, including the calibration gate and failed primary test.
- [Double-loss analysis output](swarm/overnight/analysis-double-loss.md): forced and natural loss tables, manipulation checks and hypothesis tests.
- [ack_hold2 analysis output](swarm/overnight/analysis-ackhold2-confirm.md): complete-wave statistics and the fixed-sequence confirmation tests.
- [Final overnight analysis output](swarm/overnight/analysis-final.md): the combined analysis of mechanism, clean-link and natural-loss runs.
- [Internet survey tables](swarm/realnet/summary.md): negotiation outcomes, partial ACK classes and per-site penalty summaries.
- [Sentinel summary tables](swarm/prelim/sentinel/sentinel-summary.md): preliminary wire checks, head-loss artifacts and interoperability counts.
- [Trailer comparison table](swarm/prelim/srv-trailer/trailer-table.md): preliminary control and trailer timings at 20 and 100 ms RTT.
- [iw_fit analysis output](swarm/prelim/iw-fit/analysis-iw-fit.txt): per-cell tables, bootstrap CIs, pooled means and failure counts (plus a [successful-trials-only view](swarm/prelim/iw-fit/analysis-iw-fit-successful-only.txt) and the [pcap manipulation check](swarm/prelim/iw-fit/manipulation-check-pcap.tsv)).

## Pre-registrations

- [Population test plan](swarm/PREREG-DEVBOX-POPULATION.md): the parallel lab design, single-worker calibration and population mean tests.
- [Real-server replication plan](swarm/PREREG-DEVBOX-REALSERVER-REPLICATION.md): the larger direct replication with 2,500 connections per cell.
- [First real-server plan](swarm/PREREG-DEVBOX-REALSERVER.md): the original server deployment, path checks and frozen analysis criteria.
- [Internet survey plan](swarm/REALNET-PREREG.md): definitions and reporting rules fixed before public-internet data collection.
- [Overnight sweep plan](swarm/PREREG-OVERNIGHT.md): combined-intervention hypotheses, launch order and complete-wave stopping rules.

Other experiment pre-registrations are embedded in the YAML headers in [configs/sweeps](../configs/sweeps/).

## Research and ideas

- [Synthesis: what actually helps ML-KEM-768 delivery](swarm/SYNTHESIS-MLKEM-DELIVERY.md): ranking of the 65 checked mechanisms, next experiments, and where ack_hold2 and srv_trailer fit.
- [Codex research swarm, January 2027](swarm/codex-swarm/README.md): 108 research agents, 522 ideas, 315 mechanisms, adversarial checks; finds that today's all-connection costs are small and future PQ certificates are the big one.
- [ML-KEM bottleneck survey](MLKEM768-BOTTLENECKS.md): sourced claims about network and computation costs, separated from ML-DSA certificate costs.
- [Literature alignment](RESEARCH-ALIGNMENT-KEM.md): a pre-run review of the packet-boundary hypothesis and possible measurement bias.
- [ack_hold regression](swarm/ACKHOLD-REGRESSION.md): post hoc diagnosis of double-loss failures and the exploratory fresh-head repair.
- [Prior art for the finding](swarm/PRIOR-ART-FINDING.md): a literature review of the observed penalty and partial-ACK mechanism.
- [Wave 1 ideation](swarm/WAVE1-IDEATION.md): candidate interventions, critiques and rankings before measurement.
- [Wave 3 research](swarm/WAVE3-RESEARCH.md): ack_hold mechanism research, deployment questions and experimental design.
- [Infrastructure fixes](swarm/INFRA-WIDE-FIX.md): possible server and network changes, with measured facts separated from predictions.
- [Sender-side proposal](swarm/SENDER-FIX-PROPOSAL.md): an untested Linux TCP proposal addressing partial-ACK probe timing.
- [Packet-bottleneck side proposal](swarm/SIDE-PROPOSAL-MLKEM-BOTTLENECKS.md): a research synthesis of TLS and QUIC ideas, with known corrections noted.
- [Side-proposal critique](swarm/ideas/side-proposal-critic.md): a review of contradictions, missing evidence and limitations in that synthesis.
- [Creative research round](swarm/WILD-IDEAS.md): exploratory ideas and prototype plans whose prior-art claims need verification.
- [ML-KEM variant study](swarm/MLKEM-INTERNAL-VARIANTS.md): a research report on proposed variant sizes and their ClientHello packet implications.
- [Network emulation research](research/netns-netem.md): namespace, veth, netem and capture design, with verification status recorded.
- [Packet analysis research](research/pcap-analysis.md): pcap parsing, metrics and sweep-planning methods tested with synthetic captures.
- [Rust API research](research/rust-api.md): versioned rustls, aws-lc-rs and certificate API notes gathered before implementation.

## Setup and operations

- [Adding an optimisation](ADDING-AN-OPTIMISATION.md): the procedure for implementing an intervention and evaluating it against a control.
- [WSL setup](SETUP-WSL.md): installation and environment verification for the original Windows and WSL2 measurement machine.
- [macOS setup](SETUP-MACOS.md): native platform limits and Linux options, including Lima, for running sweeps from a Mac.
- [Moving to a Mac](MOVING-TO-MAC.md): the original migration route and remote access to the Linux measurement machine.
- [Dependencies](DEPENDENCIES.md): system, Python and Rust dependencies with versions recorded on the reference machine.
- [Implementation notes](IMPLEMENTATION-NOTES.md): design deviations, implementation choices and diagnosed bugs.
- [Dashboard design](DASHBOARD-DESIGN.md): contracts for the read-only progress dashboard and its display labels.
- [Interoperability and safety](INTEROP.md): a December 2026 snapshot of intervention behaviour across TLS implementations.

## Archive

- [Original build specification](SPEC.md): the initial harness requirements and WSL2 environment mandate.
- [September handoff](HANDOFF.md): historical project state, datasets and next steps before the ack_hold work.
- [Early research direction](RESEARCH-DIRECTION.md): partly superseded intervention proposals based on the original baseline run.
- [Devbox handoff](swarm/HANDOFF-DEVBOX.md): January 1 launch instructions written before the real-server and population tests finished.
- [ack_hold draft write-up](swarm/WRITEUP-ACKHOLD.md): an author-facing draft with placeholders for then-pending natural-loss results.
- [Interim overnight results](swarm/RESULTS-OVERNIGHT-M.md): mechanism and clean-link verdicts before the natural-loss run completed.
- [Mechanism-only analysis](swarm/overnight/analysis-M.md): an early report with clean-link and natural-loss inputs still missing.
- [Mechanism and clean-link analysis](swarm/overnight/analysis-M-clean.md): the next interim report, before natural-loss data were available.
- [Replication progress log](swarm/PROGRESS-DEVBOX-REALSERVER-REPLICATION.md): connection counts and run health recorded without outcome analysis.
- [Last saved population progress](swarm/devbox-progress/LATEST.md): the final saved health snapshot, at 06:40 UTC before completion.
- [Population snapshot, January 1 at 14:27](swarm/devbox-progress/snapshot-20270101T1427Z.md): blind worker health at 103,597 executions.
- [Population snapshot, January 1 at 16:27](swarm/devbox-progress/snapshot-20270101T1627Z.md): blind worker health at 333,910 executions.
- [Population snapshot, January 1 at 18:27](swarm/devbox-progress/snapshot-20270101T1827Z.md): blind worker health at 563,512 executions.
- [Population snapshot, January 1 at 20:28](swarm/devbox-progress/snapshot-20270101T2028Z.md): blind worker health at 792,923 executions.
- [Population snapshot, January 1 at 22:28](swarm/devbox-progress/snapshot-20270101T2228Z.md): blind worker health at 1,025,065 executions.
- [Population snapshot, January 2 at 04:40](swarm/devbox-progress/snapshot-20270102T0440Z.md): blind worker health at 1,740,701 executions.
- [Population snapshot, January 2 at 06:40](swarm/devbox-progress/snapshot-20270102T0640Z.md): blind worker health at 1,971,977 executions.
- [Interop handshake table](interop/run-2026-12-09/e2e.md): end-to-end outcomes for ClientHello shapes and intervention arms.
- [Interop probe matrix](interop/run-2026-12-09/matrix.md): TLS stack responses to record layouts and early ChangeCipherSpec probes.
- [Interop versions](interop/run-2026-12-09/versions.txt): exact platform and tool versions for the archived interoperability run.
- [Internet survey packet timelines](swarm/realnet/timelines-sample.txt): sample control and forced-drop packet sequences.
- [Sentinel packet timelines](swarm/prelim/sentinel/timelines-sample.txt): sample packet sequences from the preliminary client prototype.
