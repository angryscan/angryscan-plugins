per-mode = Person entity mode
    .description = Controls how person (PER) NER spans are emitted: standalone findings, boost-only signals, or disabled.

org-mode = Organization entity mode
    .description = Controls how organization (ORG) NER spans are emitted: boost-only signals, standalone findings, or disabled.

loc-mode = Location/address entity mode
    .description = Controls whether location/address (LOC) NER spans are emitted as boost-only signals or disabled.

pre-filter = Deterministic chunk pre-filter
    .description = When set to auto, skips chunks with non-prose payloads such as hex/base64 blobs or bare numbers before ONNX inference.

max-concurrent-inferences = Maximum concurrent ONNX inferences
    .description = Upper bound on parallel ONNX Runtime inference executions (1 for 8 GB RAM budget, up to 2).
