import assert from "node:assert/strict";
import test from "node:test";
import {
  isPrivateOrReservedIp,
  SsrfValidationError,
  validateScanTarget,
} from "../src/security/ssrf.js";

test("isPrivateOrReservedIp flags loopback, RFC1918, link-local, and IPv6 internal ranges", () => {
  assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("10.10.0.5"), true);
  assert.equal(isPrivateOrReservedIp("172.16.5.1"), true);
  assert.equal(isPrivateOrReservedIp("192.168.1.1"), true);
  assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("::1"), true);
  assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("fc00::1"), true);

  assert.equal(isPrivateOrReservedIp("77.88.55.242"), false);
  assert.equal(isPrivateOrReservedIp("1.1.1.1"), false);
});

test("validateScanTarget blocks SSRF targets and embedded credentials", async () => {
  await assert.rejects(
    () => validateScanTarget("http://127.0.0.1:8080/admin"),
    SsrfValidationError,
  );
  await assert.rejects(
    () => validateScanTarget("http://169.254.169.254/latest/meta-data/"),
    SsrfValidationError,
  );
  await assert.rejects(
    () => validateScanTarget("http://localhost:3000"),
    SsrfValidationError,
  );
  await assert.rejects(
    () => validateScanTarget("https://user:pass@example.com"),
    SsrfValidationError,
  );
  await assert.rejects(
    () => validateScanTarget("http://service.internal"),
    SsrfValidationError,
  );
});

test("validateScanTarget allows built-in /demo/ origin and public IPs", async () => {
  const demo = await validateScanTarget(
    "http://localhost:3080/demo/vulnerable-clinic.html",
    {
      allowSelfOrigin: "http://localhost:3080",
    },
  );
  assert.equal(demo.hostname, "localhost");

  const pub = await validateScanTarget("77.88.55.242");
  assert.equal(pub.normalizedUrl, "https://77.88.55.242/");
});
