# Provider webhooks through the encrypted relay

This example uses a separate HTTPS ingress host for Linear, Sentry, and Datadog and an enrolled Howl device that launches Claude and Codex tasks. The ingress host sees the provider request and verifies it. The control plane queues ciphertext. The launch device decrypts the delivery, fetches the report, and posts the work to an encrypted channel.

## Pair the launch device and ingress host

1. On the launch device, set `HOWL_STATE` to its enrolled Howl state directory. Start the mesh and the Claude and Codex services. Both agent devices need to be members of the triage channel and configured to accept task pickup from the launch device.
2. Add the three rules from [swarm-webhooks.example.json](swarm-webhooks.example.json) to `$HOWL_STATE/swarm-webhooks.json`. Preserve existing rules and set the file mode to `600`. Replace the channel and agent device ID placeholders.
3. Run the following on the launch device in a private working directory. For each of the three rules, put the printed digest in the corresponding `token_sha256` field. The `.token` files contain the pairing credentials.

   ```sh
   umask 077
   mkdir -p pairing
   for rule in linear-issues sentry-issues datadog-alerts; do
     openssl rand -hex 32 | tr -d '\n' > "pairing/$rule.token"
     printf '%s ' "$rule"
     openssl dgst -sha256 -r "pairing/$rule.token" | cut -d ' ' -f 1
   done
   ```

4. After saving the rule digests, pair the three senders. Transfer only the resulting sender directories to the ingress host over SSH or another secure channel. Keep each directory at mode `700` and its `sender.json` file at mode `600`.

   ```sh
   howl webhook relay pair "$HOWL_STATE" linear-issues pairing/linear-sender < pairing/linear-issues.token
   howl webhook relay pair "$HOWL_STATE" sentry-issues pairing/sentry-sender < pairing/sentry-issues.token
   howl webhook relay pair "$HOWL_STATE" datadog-alerts pairing/datadog-sender < pairing/datadog-alerts.token
   howl webhook relay run "$HOWL_STATE"
   ```

5. Configure [read-only triage source credentials](../../docs/mcp-gateway.md#connect-triage-sources) on the launch device and allow the triage channel in `swarm-sources.json`. To test from the webhook titles, set `"include_summary": true` on the relevant ingress routes. When a title is present, Howl uses it as the report.

## Configure the ingress host

Create an ingress directory with mode `700`. Copy [ingress.example.json](ingress.example.json) to `ingress.json` in that directory and set its mode to `600`. Place the three paired sender directories beside it. The example resolves sender paths relative to `ingress.json`.

Set the provider webhook URLs to your public HTTPS hostname followed by the paths below. Save each provider credential in a separate file with mode `600` beside `ingress.json`.

| Provider | Callback path | Credential file and value |
| --- | --- | --- |
| Linear | `/howl-webhooks/linear` | `linear.secret` with the webhook signing secret. Subscribe to Issue events. |
| Sentry | `/howl-webhooks/sentry` | `sentry.secret` with the Internal Integration Client Secret. Subscribe to Issues or use the integration as an Issue Alert action. |
| Datadog | `/howl-webhooks/datadog` | `datadog.secret` with a random token. Send the same token in the custom `Authorization: Bearer <token>` header. |

Set the Datadog webhook's JSON payload to the following. `$ID` identifies the event for deduplication. `$ALERT_ID` identifies the monitor to look up when present. [Datadog Webhooks docs](https://docs.datadoghq.com/integrations/webhooks/)

```json
{
  "event_id": "$ID",
  "monitor_id": "$ALERT_ID",
  "title": "$EVENT_TITLE"
}
```

Start the receiver on the ingress host with `INGRESS_DIR` pointing to the configured directory. Restart the receiver after changing its credentials or routes.

```sh
howl webhook relay ingress "$INGRESS_DIR" 127.0.0.1:8486
```

## Publish only the webhook path

On a Tailscale Funnel host, use an unused HTTPS port supported by Funnel or a port that is already public. The example uses `10000`. Inspect its current routes before adding the mount. Funnel makes the selected port public, including other paths on that port. The target includes `/howl-webhooks` because Tailscale removes the mount prefix before forwarding the request. [Funnel CLI docs](https://tailscale.com/docs/reference/tailscale-cli/funnel) · [Tailscale proxy implementation](https://github.com/tailscale/tailscale/blob/v1.102.3/ipn/ipnlocal/serve.go#L1127-L1132)

```sh
tailscale funnel status
sudo tailscale funnel --bg --https=10000 --set-path=/howl-webhooks \
  http://127.0.0.1:8486/howl-webhooks
tailscale funnel status
```

Use the HTTPS hostname in the Funnel output for the provider URLs. For example, the Linear URL has the form `https://your-ingress.your-tailnet.ts.net:10000/howl-webhooks/linear`. To remove just this mount, run `sudo tailscale funnel --https=10000 --set-path=/howl-webhooks off`.

## Verify a delivery

From outside the tailnet, set `HOWL_PUBLIC` to the public HTTPS origin without a trailing slash. Each of these unsigned requests should return `401`.

```sh
for provider in linear sentry datadog; do
  curl -sS -o /dev/null -w "$provider %{http_code}\n" \
    -H 'Content-Type: application/json' --data '{}' \
    "$HOWL_PUBLIC/howl-webhooks/$provider"
done
```

Trigger one fresh issue or monitor event per provider. Check for HTTP `200` in its delivery history and one new source-matching run in the configured Howl channel. For these supported events, the HTTP response acknowledges queuing. Check the thread for Codex's review and Claude's final result. Replay the identical delivery and confirm that the channel still has one run for that event. Replay a Linear test request within 60 seconds of its signed timestamp to exercise deduplication.
