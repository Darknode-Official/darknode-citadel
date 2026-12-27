// Rule builder tests: node test/rules.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const src = readFileSync(new URL("../citadel.js", import.meta.url), "utf8");
const C = await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"));
const logs = C.getAllLogs();
let n = 0; const t = (name, fn) => { fn(); n++; console.log("ok   " + name); };
const hits = (q) => { const r = C.testDetection(q, logs); assert.equal(r.error, undefined, r.error); return r.hits; };

t("field=value counts the same events as the raw data", () => assert.equal(hits("EventCode=4625").length, logs.filter((l) => l.data.eventId === 4625).length));
t("wildcards, implicit AND, quotes and ignored index", () => {
  const r = C.testDetection('index=windows EventCode=4688 NewProcessName="*powershell.exe*"', logs);
  assert.ok(r.hits.length > 0 && r.hits.every((l) => l.data.eventId === 4688 && /powershell\.exe/i.test(l.data.data.NewProcessName)));
  assert.deepEqual(r.ignored, ["index=windows"]);
});
t("OR joins neighbours, NOT and != exclude", () => {
  assert.equal(hits("EventCode=4624 OR EventCode=4625").length, hits("EventCode=4624").length + hits("EventCode=4625").length);
  assert.equal(hits("NOT EventCode=4625").length, logs.length - hits("EventCode=4625").length);
  assert.equal(hits("EventCode!=4625").length, hits("NOT EventCode=4625").length);
});
t("bare words search the text, special characters are literal", () => {
  assert.equal(hits("mimikatz").length, logs.filter((l) => /mimikatz/i.test(l.raw)).length);
  assert.equal(hits('"[UFW BLOCK]"').length, logs.filter((l) => l.raw.includes("[UFW BLOCK]")).length);
});
t("numbers compare as numbers", () => assert.ok(hits("bytes>1000000").length > 0 && hits("bytes>1000000").length < hits("bytes>1").length));
t("stats and where group and filter", () => {
  const all = C.testDetection("EventCode=4625 | stats count by TargetUserName", logs), top = C.testDetection("EventCode=4625 | stats count by TargetUserName | where count > 99", logs);
  assert.ok(all.rows.length > 0 && all.rows.reduce((a, r) => a + r.count, 0) <= all.hits.length);
  assert.equal(top.rows.length, 0);
});
t("unsupported or broken searches say so", () => {
  for (const q of ["", "(a b)", "a OR", "NOT", 'x="', "x=", "a | sort x", "a | where count > 3", "bytes>abc"]) assert.ok(C.parseQuery(q).error, q);
});
const mk = (ts, id, ip) => ({ ts, format: "windows", source: "H1", raw: "EventID:" + id, data: { eventId: id, data: { IpAddress: ip } } });
const rule = { eventA: "EventID 4625 - Failed Login", eventB: "EventID 4624 - Successful Login", field: "Source IP", threshold: 3, minutes: 5 };
const T = (m) => "2026-01-01T00:0" + m + ":00Z";
t("correlation needs the count, the order, the window and the same field value", () => {
  const f = [mk(T(1), 4625, "1.1.1.1"), mk(T(2), 4625, "1.1.1.1"), mk(T(3), 4625, "1.1.1.1")];
  const run = (l, r) => C.testCorrelation({ ...rule, ...r }, l).length;
  assert.equal(run([...f, mk(T(4), 4624, "1.1.1.1")]), 1);
  assert.equal(run([...f, mk(T(4), 4624, "2.2.2.2")]), 0);
  assert.equal(run([mk(T(0), 4624, "1.1.1.1"), ...f]), 0);
  assert.equal(run([...f, mk(T(9), 4624, "1.1.1.1")]), 0);
  assert.equal(run([...f, mk(T(4), 4624, "1.1.1.1")], { threshold: 4 }), 0);
});
t("every event and field option in the form is understood", () => {
  const opts = (f) => { const m = new RegExp('data-f="' + f + '"[^>]*>([\\s\\S]*?)</select>').exec(src); return [...m[1].matchAll(/<option(?: selected)?>([^<]+)</g)].map((x) => x[1]); };
  for (const a of opts("eventA")) for (const b of opts("eventB")) for (const field of opts("field")) assert.ok(Array.isArray(C.testCorrelation({ eventA: a, eventB: b, field, threshold: 1, minutes: 60 }, logs)));
  for (const source of opts("source")) assert.doesNotMatch(C.toSigma({ name: "x", source, severity: "High", logic: "a" }, "id").yaml, /undefined/);
});
t("Sigma export keeps the logic and says what it leaves out", () => {
  const y = C.toSigma({ name: "It's a test", mitre: "T1059.001", source: "Windows Events", severity: "High", logic: "EventCode=4688 Image=*\\cmd.exe OR Image=*\\pwsh.exe NOT User=SYSTEM | stats count by User | where count > 3" }, "id-1").yaml;
  assert.match(y, /title: 'It''s a test'/); assert.match(y, /attack\.t1059\.001/); assert.match(y, /EventID: 4688/);
  assert.match(y, /condition: selection_1 and \(selection_2 or selection_3\) and not filter_4/); assert.match(y, /# Not included: count by User where count > 3/);
});
t("no tab's markup is cut short by a stray semicolon", () => assert.doesNotMatch(src, /';\s*\n\s*'</));
console.log("\n" + n + " passed");
