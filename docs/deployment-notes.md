# Deployment notes (collected while building; story 15 turns these into manifests)

## Upload size limits must match at every hop

| Hop | Setting | Value |
| --- | --- | --- |
| AKS ingress (NGINX) | `nginx.ingress.kubernetes.io/proxy-body-size` | `101m` (biggest allowed file, 100 MB, plus the multipart framing) |
| API middleware | `BodyLimitMiddleware` (`app/api/body_limit.py`) | same cap, derived from `PURPOSE_LIMITS` + `BODY_OVERHEAD` |
| Handler | per purpose: 5, 50 or 100 MB | checked from the multipart size, then again while streaming to storage |

The ingress is the first line: it refuses a big body before it reaches a pod. The middleware protects the pod when
something skips the ingress. Neither can know the purpose, so the exact 5 / 50 MB limits are applied by the handler, after
the body has arrived (at most about 100 MB of temporary disk per request). Set ephemeral storage limits on the pod for that.

Raise the ingress read and send timeouts above the transfer timeout (10 minutes, `UPLOAD_TRANSFER_TIMEOUT_SECONDS`).

## Upload lifecycle values

- `UPLOAD_TRANSFER_TIMEOUT_SECONDS` = 600: after this a retry with the same Idempotency-Key restarts an unfinished upload.
- `UPLOAD_TIMEOUT_SECONDS` = 3600: the reconcile job marks still-unfinished uploads `UPLOAD_FAILED` and deletes their blob.
