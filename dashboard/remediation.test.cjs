const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const html = fs.readFileSync(__dirname + "/index.html", "utf8");
const script = new vm.Script(html.split("<script>")[1].split("</script>")[0]);

function element() {
  return {
    children: [],
    append(child) { this.children.push(child); },
    addEventListener(name, callback) { this[name] = callback; }
  };
}

function dashboard(enabled, jobs = []) {
  const elements = {}, posts = [];
  const context = vm.createContext({
    document: {
      getElementById: id => elements[id] ??= element(),
      createElement: element
    },
    window: {confirm: () => false},
    fetch: async (path, options) => {
      if (options.method === "POST") posts.push({path, body: options.body});
      const data = {items: jobs, execution_enabled: enabled, job: {execution_id:"1", status:"queued"}};
      return {ok: true, text: async () => JSON.stringify(data)};
    }
  });
  script.runInContext(context);
  return {context, elements, posts};
}

const approval = {
  approval_id: "abc", decision: "approved", approval_scope: "simulation_only",
  expired: false, expires_at: "2099-01-01T00:00:00Z"
};
const item = {approval, status: "passed", executor_mode: "apt_simulation", asset_key: "test"};

test("only a live, unused, native approval and enabled server offer installation", async () => {
  for (const [candidate, enabled, jobs] of [
    [item, false], [item, true, [{approval_id:"abc", status:"cancelled"}]],
    [{...item, executor_mode:"mock"}, true], [{...item, status:"blocked"}, true],
    [{...item, approval:{...approval, expired:true}}, true],
    [{...item, approval:{...approval, decision:"rejected"}}, true]
  ]) {
    const {context, posts} = dashboard(enabled, jobs);
    const root = element();
    await context.showExecution(root, candidate);
    assert.equal(root.children[0]?.children.length || 0, 0);
    assert.equal(posts.length, 0);
  }
});

test("installation needs separate confirmation and sends no package arguments", async () => {
  const {context, posts} = dashboard(true);
  const root = element();
  await context.showExecution(root, item);
  const button = root.children[0].children[0];
  await button.onclick();
  assert.equal(posts.length, 0);
  context.window.confirm = () => true;
  await button.onclick();
  assert.equal(posts.length, 1);
  assert.equal(posts[0].path, "/api/v1/platform/remediation/approvals/abc/execution-jobs");
  assert.deepEqual(JSON.parse(posts[0].body), {idempotency_key:"dashboard-abc"});
});

test("only queued jobs offer cancellation and result text is escaped", async () => {
  const {context, elements, posts} = dashboard(true);
  const job = {execution_id:"1", asset_key:"<host>", status:"queued"};
  assert.match(context.renderExecution(job), /data-cancel/);
  const running = context.renderExecution({...job, status:"running"});
  assert.doesNotMatch(running, /data-cancel|<host>/);
  context.window.confirm = () => true;
  await elements.executionHistory.click({target:{dataset:{cancel:"1"}}});
  assert.equal(posts[0].path, "/api/v1/platform/remediation/execution-jobs/1/cancel");
});
