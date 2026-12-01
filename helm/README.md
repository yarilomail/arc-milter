# arc-milter

The Helm chart of the ARC sealing milter of [YariloMail](https://yarilomail.org).
It adds an ARC set (RFC 8617) to each message the forwarding relay passes on,
sealed with the forwarder's own key; the key is read from a PostgreSQL or MySQL
table, its private half encrypted with Vault Transit.

## Install

The chart needs the key row in the `dkim` table and a Vault Transit key of its
own; the [documentation](https://doc.yarilomail.org/latest/relay/arc_milter.html)
covers both, every chart value, and the mail server side. Then:

```sh
helm install arc-milter oci://ghcr.io/yarilomail/charts/arc-milter \
  --version <version> -n mail -f my-values.yaml
```

## Verify the chart

Each released chart is signed with a keyless cosign signature issued to the
release workflow of this repository:

```sh
cosign verify ghcr.io/yarilomail/charts/arc-milter:<version> \
  --certificate-identity https://github.com/yarilomail/arc-milter/.github/workflows/ci.yaml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## License

AGPL-3.0.
