import assert from "node:assert/strict";
import test from "node:test";
import { buildVlessLink, buildXrayConfig, loadConfig, parseAddrPort, parseEnvText } from "../index.js";

test("parseEnvText and parseAddrPort parse standard .env values", () => {
  const parsed = parseEnvText('# comment\nPORT=127.0.0.1:8888\nTRANSPORT="ws"\n');
  assert.equal(parsed.PORT, "127.0.0.1:8888");
  assert.equal(parsed.TRANSPORT, "ws");
  assert.deepEqual(parseAddrPort("127.0.0.1:8888"), { ip: "127.0.0.1", port: 8888 });
});

test("buildXrayConfig and buildVlessLink default to xhttp with env overrides", () => {
  const cfg = loadConfig({
    envPath: "__missing__.env",
    env: {
      XRAY_UUID: "11111111-1111-4111-8111-111111111111",
      WS_PATH: "/custom",
      REMARK: "my-node",
      FP: "firefox",
      XHTTP_MODE: "packet-up"
    }
  });

  const xray = buildXrayConfig(cfg);
  assert.equal(xray.inbounds[0].streamSettings.network, "xhttp");
  assert.equal(xray.inbounds[0].streamSettings.xhttpSettings.mode, "packet-up");

  const link = buildVlessLink(cfg, "abc-123.trycloudflare.com");
  assert.match(link, /^vless:\/\/11111111-1111-4111-8111-111111111111@abc-123\.trycloudflare\.com:443\?/);
  assert.match(link, /type=xhttp/);
  assert.match(link, /mode=packet-up/);
  assert.match(link, /fp=firefox/);
  assert.match(link, /#my-node$/);
});

test("buildVlessLink supports ws transport and custom WS_HOST", () => {
  const cfg = loadConfig({
    envPath: "__missing__.env",
    env: {
      XRAY_UUID: "22222222-2222-4222-8222-222222222222",
      TRANSPORT: "ws",
      WS_HOST: "vpn.example.com",
      REMARK: "ws-node"
    }
  });
  const link = buildVlessLink(cfg, "ignored.trycloudflare.com");
  assert.match(link, /@vpn\.example\.com:443\?/);
  assert.match(link, /type=ws/);
  assert.match(link, /#ws-node$/);
});
