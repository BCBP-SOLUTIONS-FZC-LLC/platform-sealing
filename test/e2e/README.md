# End-to-end suite

`make test-e2e` builds `pkisrv`, starts `docker-compose.yaml` (repository root) (OpenBao, the Sigstore TSA, the real
`platform-pades-augmenter` image, and the test PKI/TSA) and runs
`TestE2E_*` against it with `-tags=e2e`.

Needs Docker, and the augmenter image: build it in the augmenter repository
(`docker build -t platform-pades-augmenter:dev .`) or set `AUGMENTER_IMAGE`.
`OPENBAO_IMAGE` and `PKI_IMAGE` override the other two. The suite skips, with
the reason, when Docker or the augmenter image is missing.
