import test from "node:test";
import assert from "node:assert/strict";
import { assertSafeUrl, followRedirects, isPublicAddress } from "../lib/safefetch.js";
import { analyzeAddress, analyzeWording, extractLinks, formAsks, registrableDomain, scoreFrom, verdictFor } from "../lib/tools.js";

test("private and metadata addresses are refused", async () => {
  for (const ip of ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "::1", "fd00::1", "::ffff:127.0.0.1"])
    assert.equal(isPublicAddress(ip), false, ip);
  assert.equal(isPublicAddress("93.184.216.34"), true);
  for (const url of ["http://127.0.0.1/", "http://[::1]/", "file:///etc/passwd", "http://example.com:22/", "http://2130706433/"])
    assert.throws(() => assertSafeUrl(url), url);
  await assert.rejects(followRedirects("http://localhost/"), /blocked/);
});

test("links are found, e-mail addresses are not links", () => {
  assert.deepEqual(extractLinks("see bit.ly/abc, now."), ["http://bit.ly/abc"]);
  assert.deepEqual(extractLinks("mail me at someone@example.com"), []);
});

test("lookalike domains are caught and official ones are not", () => {
  assert.equal(registrableDomain("a.b.ziraatbank.com.tr"), "ziraatbank.com.tr");
  assert.equal(analyzeAddress("https://www.paypal.com/x").officialBrand, "PayPal");
  assert.equal(analyzeAddress("http://paypa1-secure.xyz").imitatedBrand, "PayPal");
  assert.equal(analyzeAddress("http://ptt-kargo-takip.top/odeme").imitatedBrand, "PTT");
  assert.equal(analyzeAddress("https://pineapplefarm.org").imitatedBrand, "Apple");
});

test("a Turkish parcel scam scores as a scam, a calm message does not", () => {
  const scam = "PTT: 12 saat içinde ödeme yapmazsanız iade edilecektir http://ptt-kargo-takip.top";
  const evidence = [analyzeWording(scam), analyzeAddress(extractLinks(scam)[0])];
  assert.equal(verdictFor(scoreFrom(evidence)), "scam");
  assert.equal(verdictFor(scoreFrom([analyzeWording("Lecture moved to room B204.")])), "no_red_flags");
});

test("wording rules match whole words, not fragments", () => {
  assert.deepEqual(analyzeWording("PayPal coffee left for a moment").flags, []);
  assert.equal(analyzeWording("Please pay the fee").flags.length, 1);
});

test("only real form fields count as asking for data", () => {
  assert.deepEqual(formAsks('<script>var cvc=1, cardNumber=2</script><input name="q" type="text">'), []);
  assert.deepEqual(formAsks('<input type="password"><input autocomplete="cc-number">'), ["password", "bank card"]);
});
