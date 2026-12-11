# SL-R-1 spike harness (throwaway)

Reproduces `../../testdata/eudss-augmented.pdf`: stock EU DSS **6.5.1** extending a B-T PDF to B-LT. Findings are in `docs/spikes/sl-r-1-eudss-output.md`. Nothing here ships in the library; this directory is its own Go module (`gen/`) plus a Maven project (`harness/`), so the repo's `go build ./...`, vet and lint skip it.

## Provisional input

The B-T input is made by `pdfsign` v1.0.0 from `testfile12.pdf` of the `pdfsign` repo, **not** by the Tender Service. Re-run with a Tender-produced B-T PDF once the Tender image is available (implementation prompt, Phase 2 step 2), and replace the fixtures.

## Run

1. `gen/` builds a throwaway CA (Root, Sealing Intermediate, TSA Intermediate, sealing leaf, TSA leaf with a critical timestamping EKU), serves OCSP, the Root CRL and an RFC 3161 TSA on `:18090`, signs a PDF as ETSI CAdES-detached with a timestamp, and stays up:
   `cd gen && go build -o gen . && ./gen <outdir> <input.pdf>` (prints `READY`).
2. `harness/Extend.java` runs `PAdESService.extendDocument` with `PAdES_BASELINE_LT`, `PdfBoxNativeObjectFactory`, `setIncludeVRIDictionary(true)`, trusting only the generated root. It reaches the endpoints through `host.docker.internal`:
   `docker run --rm -v <harness>:/h -v <m2>:/root/.m2 -v <outdir>:/o -v $PWD/run.sh:/run.sh --add-host host.docker.internal:host-gateway maven:3.9-eclipse-temurin-21 sh /run.sh`
3. `dump.py <bt.pdf> <lt.pdf>` prints the appended update object by object.

Stop the generator when done.
