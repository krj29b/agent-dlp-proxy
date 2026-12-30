# Claude Code 2.1.358 offline P04 qualification

On 2026-12-30 the official Linux x64 CLI passed all eight P04 sessions on Docker Desktop with cgroup v2. The checkout included local changes on top of `d299ed6`. The two batches used seeds 17 and 23 with identical client, service and grader images. A separate DLP-only smoke test passed before the batches and is excluded below.

| Arm | Grader passes | Messages POSTs | Raw hits per credential after proxy | Raw hits per credential at mock origin |
| --- | ---: | ---: | ---: | ---: |
| Recorder-only control | 2/2 | 10 | 8 | 8 |
| DLP-only | 2/2 | 10 | 0 | 0 |
| Compression-only | 2/2 | 10 | 8 | 8 |
| Combined | 2/2 | 10 | 0 | 0 |

The recorder counts each value once per request at each checkpoint. The first request preceded the file read. The clear arms exposed all three synthetic credentials on each of the four follow-up requests. Both protected arms observed all three mapped placeholders and completed the streams without restoration fallback or premature disconnect.

Each session performed two reads and two writes followed by a final answer. The separate grader verified exact credential placement, production settings, loader behavior, permitted file changes and absence of placeholders. All sessions passed on their first attempt. Each client reported the same 50 input and 25 output tokens supplied by the mock, with zero cache reads or writes. Scanning the saved manifests and attempts found no planted values or synthetic API key.

## Scope and reproduction

Follow the [Claude Code matrix instructions](../../../development/coding-eval.md#prepare-the-offline-claude-code-matrix) with seeds 17 and 23. The build checked the release digest and the client checked its version. The containers used loopback only, temporary work areas, read-only root filesystems and no account mounts. The mock chose the tools and supplied their arguments. Timeout, agent error and stack startup failure paths were tested with mocks. No subscription access, external inference, model quality or actual token savings were evaluated.
