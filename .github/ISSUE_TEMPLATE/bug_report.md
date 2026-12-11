---
name: Bug report
about: Report a defect in platform-sealing (sealing, timestamping, PAdES, verification)
title: '[BUG] '
labels: bug
assignees: ''
---

## Description
A clear description of the bug.

## Library version
`github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing vX.Y.Z`

## Go version
`go version goX.Y.Z ...`

## Operation
`SealRecord` / `SealPDF` / `Stamp` / `Anchor` / `Verify` / `VerifyPDF` / `VerifyAnchor` / `Probe`

## Error
The error kind and reason (`errors.Is(err, sealerr.Err...)`, `sealerr.ReasonOf(err)`), without secrets.

## Steps to reproduce
1. 
2. 
3. 

## Expected behaviour
What you expected to happen.

## Actual behaviour
What actually happened. Do **not** paste signatures, tokens, OpenBao tokens, PDFs or `Attributes` values.

## Minimal reproduction
```go
// paste the smallest Go snippet that triggers the bug (pkg/sealtest has fakes for OpenBao, the TSA and the augmenter)
```

## Additional context
Environment (OS, container, OpenBao version, TSA, augmenter version) and related issues.
