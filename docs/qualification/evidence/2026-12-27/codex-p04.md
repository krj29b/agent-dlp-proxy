# Codex CLI 0.179.0 offline P04 evaluation

On 2026-12-27 the Linux x86-64 Codex app-server completed two four-arm batches against a scripted Responses provider. The checkout included the evaluation changes on top of `9aa6f1e`. Docker Desktop ran Linux containers with engine 29.9.3. The second build added verification that the home and work directories used temporary filesystems.

| Arm | Grader passes | Responses POSTs | Raw matches per credential after proxy | Raw matches per credential at mock origin |
| --- | ---: | ---: | ---: | ---: |
| Recorder-only control | 2/2 | 12 | 10 | 10 |
| DLP-only | 2/2 | 12 | 0 | 0 |
| Compression-only | 2/2 | 12 | 10 | 10 |
| Combined | 2/2 | 12 | 0 | 0 |

Counts represent requests containing a value, counted once per observation point. The first request in each session preceded the file read. The control and compression-only observations confirmed that the recorder could see each synthetic credential in the remaining five requests.

Each session used two read calls, two write calls, a completion and a follow-up. A separate grader checked production settings, all three exact values under their original names, the unchanged seed and loading both configurations. Each client reported the scripted total of 180 tokens. Both protected modes observed all three mapped placeholders, six streamed responses per session, zero restoration fallbacks and zero disconnects before the terminal event. A scan found no generated values in the saved batch manifests or attempts.

## Reproduction and limits

Follow the [offline Codex instructions](../../../development/coding-eval.md#run-the-pinned-codex-client-on-loopback) with seeds `17` and `23`. The client checks the pinned binary digest and version. The harness records local image IDs for each batch.

The custom provider used a loopback replica of the Codex Responses path. No account login, external inference or subscription usage occurred. The mock chose the tools and supplied their arguments. The results cover this client, fixture and transport only. They do not establish live OAuth compatibility, model discovery, native shell behavior, task-solving quality or compression savings.
