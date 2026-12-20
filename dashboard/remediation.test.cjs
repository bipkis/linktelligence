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

test("interface capacity separates negotiated speed, supported maximum and virtual links", () => {
  const {context,elements} = dashboard(false);
  context.renderInterfaces({topology:{collector_interfaces:[
    {name:"<nic>",state:"up",speed_mbps:100,max_supported_mbps:2500,speed_source:"sysfs"},
    {name:"bridge",kind:"virtual",state:"down"}
  ]}}, "collectorInterfaces");
  const html = elements.collectorInterfaces.innerHTML;
  assert.match(html,/100 Мбит\/с/);
  assert.match(html,/2,5 Гбит\/с/);
  assert.match(html,/Ниже максимума/);
  assert.match(html,/Виртуальные интерфейсы/);
  assert.match(html,/&lt;nic&gt;/);
  context.renderInterfaces({topology:{}}, "collectorInterfaces");
  assert.doesNotMatch(elements.collectorInterfaces.innerHTML,/Гбит/);
});

test("graph distinguishes reported LLDP from inferred links and flags conflicting conclusions", () => {
  const {context, elements} = dashboard(false);
  const snapshot = {
    topology: {
      nodes: [{id:0,type:"switch"},{id:1,type:"host"},{id:2,type:"router"}],
      edges: [
        {source:0,target:1,bandwidth:100,throughput:0,evidence:{
          link:"lldp", bandwidth:"measured", throughput:"measured", observed_at:"2020-01-01T00:00:00Z"}},
        {source:0,target:2,bandwidth:1000,throughput:100,evidence:{link:"fdb",bandwidth:"default",throughput:"default"}}
      ]
    },
    diagnostics: {
      comparison: {bottleneck:{gnn:true,rules:false,matches:false}},
      input_quality:{components:1, isolated_nodes:[], max_age_seconds:3600,
        link_sources:{lldp:1,fdb:1}, throughput_sources:{measured:1}, bandwidth_sources:{measured:1}}
    }
  };
  context.renderEvidence(snapshot);
  context.renderTopologyGraph(snapshot.topology);
  assert.match(elements.topologyGraph.innerHTML, /stroke-dasharray="8 5"/);
  assert.match(elements.topologyGraph.innerHTML, /stroke-dasharray="none"/);
  assert.match(elements.linkRows.innerHTML, /0 Мбит\/с · измерено/);
  assert.match(elements.graphEvidence.textContent, /1 из 2/);
  assert.match(elements.topologyWarnings.innerHTML, /расходятся/);
  assert.match(elements.topologyWarnings.innerHTML, /старше часа/);
  assert.match(elements.modelComparison.innerHTML, /Есть<\/td><td>Нет/);
  context.renderEvidence({topology:{edges:[{source:1,target:2}]}});
  assert.match(elements.topologyWarnings.innerHTML, /неизвестен/);
  assert.equal(elements.modelComparison.innerHTML, "");
  context.renderEvidence(null);
  assert.equal(elements.linkDetails.hidden,true);
  assert.equal(elements.topologyWarnings.innerHTML,"");
});

test("comparison escapes identities and reports missing coverage", () => {
  const {context} = dashboard(false);
  const html = context.renderDiff({
    nodes:{added:[{key:"<asset>",after:"switch"}],removed:[],changed:[]},
    edges:{added:[],removed:[],changed:[]}, scores:[null,0],
    same_model:false, provisional:true, excluded:[{nodes:1,edges:1},{nodes:0,edges:0}]
  });
  assert.match(html,/&lt;asset&gt;/);
  assert.match(html,/Сопоставление неполное/);
  assert.match(html,/несопоставимы/);
  assert.match(html,/0\.000/);
});

test("zero accuracy remains distinct from an empty expert sample", () => {
  const {context} = dashboard(false);
  const html = context.renderMetrics({reviewed:1,provisional_count:0,load_n:1,
    load_accuracy:0, security_n:0, score_n:0});
  assert.match(html,/0\.0%/);
  assert.match(html,/—<\/td><td>0/);
});

test("network observations do not mask stale reports or partial APT coverage", () => {
  const {context, elements} = dashboard(false);
  const asset = {
    asset_key:"a", hostname:"<test>", last_seen:"2026-12-20T00:00:00Z",
    last_agent_seen:"2026-12-15T00:00:00Z",
    metadata:{apt_policy:{status:"checked", checked_at:"2026-12-15T00:00:00Z",
      checked_package_count:128, requested_package_count:540, truncated:true}},
    remediation_readiness:{agent_freshness:"stale", apt_freshness:"stale",
      registration:"not_enrolled", executor_mode:"disabled"}
  };
  context.renderAssets([asset]);
  vm.runInContext('selectedFindingAssets.set("finding","a");updateRemediationSelectionCount()',context);
  assert.match(elements.assetsRows.innerHTML,/Отчёт устарел/);
  assert.match(elements.assetsRows.innerHTML,/128 из 540/);
  const warning=elements.selectionReadiness.innerHTML;
  assert.match(warning,/Данные APT устарели/);
  assert.match(warning,/Симуляция отключена/);
  assert.match(warning,/Исполнитель не зарегистрирован/);
  assert.match(warning,/&lt;test&gt;/);
  assert.doesNotMatch(warning,/поставщик/);
  assert.equal(elements.createRemediationPlanBtn.disabled,false);
});

test("only eligible drafts can queue, even after an APT refresh", () => {
  const {context,elements}=dashboard(false);
  const asset={asset_key:"a",metadata:{apt_policy:{status:"checked",checked_at:"t1"}},
    remediation_readiness:{apt_freshness:"fresh",registration:"enrolled",executor_mode:"apt_simulation"}};
  context.renderAssets([asset]);
  const plan={asset:{asset_key:"a",apt_policy_checked_at:"t1"},plan_id:"p",items:[{
    proposed_operation:"apt_package_upgrade", remediation_status:"fix_available",apt_identity_verified:true}]};
  const render=()=>{
    context.renderRemediationPlans([plan]);
    return elements.remediationPlans.innerHTML;
  };
  assert.doesNotMatch(render(),/disabled onclick="queuePlanSimulation/);
  asset.metadata.apt_policy.checked_at="t2";
  assert.match(render(),/Данные APT изменились/);
  assert.match(render(),/disabled onclick="queuePlanSimulation/);
  assert.match(render(),/button onclick="loadPlanSimulation/);
  plan.asset.apt_policy_checked_at="t2";
  plan.items[0].apt_identity_verified=false;
  assert.match(render(),/disabled onclick="queuePlanSimulation/);
});

test("executor availability and read-only APT refresh are scoped to one registered asset",async()=>{
  const {context,elements,posts}=dashboard(false);
  const asset={asset_key:'mac:00:11',remediation_readiness:{
    registration:"enrolled",executor_mode:"apt_simulation",executor_status:"online"
  }};
  context.renderAssets([asset]);
  assert.match(elements.assetsRows.innerHTML,/В сети/);
  assert.match(elements.assetsRows.innerHTML,/Обновить данные APT/);
  const button={dataset:{asset:asset.asset_key},disabled:false};
  await context.refreshAssetApt(button);
  assert.equal(posts.length,1);
  assert.equal(posts[0].path,"/api/v1/platform/remediation/apt-refresh");
  assert.deepEqual(JSON.parse(posts[0].body),{asset_key:asset.asset_key});
  asset.remediation_readiness.apt_refresh={status:"running"};
  context.renderAssets([asset]);
  assert.match(elements.assetsRows.innerHTML,/Чтение данных APT/);
  assert.match(elements.assetsRows.innerHTML,/disabled title=/);
  asset.remediation_readiness.executor_mode="mock";
  context.renderAssets([asset]);
  assert.doesNotMatch(elements.assetsRows.innerHTML,/Обновить данные APT/);
});

test("visible assets poll faster during a refresh and invalidate the old draft on completion",async()=>{
  const {context,elements}=dashboard(false);
  let timer;
  context.setTimeout=(callback,delay)=>{timer={callback,delay};return 1;};
  context.clearTimeout=()=>{};
  vm.runInContext('adminKey="test";',context);
  const asset={asset_key:"test",metadata:{apt_policy:{status:"checked",checked_at:"old"}},
    remediation_readiness:{executor_status:"online",registration:"enrolled",executor_mode:"apt_simulation",
      apt_freshness:"fresh",apt_refresh:{status:"queued"}}};
  context.renderAssets([asset]);
  context.renderRemediationPlans([{plan_id:"p",asset:{asset_key:"test",apt_policy_checked_at:"old"},items:[]}]);
  assert.equal(timer.delay,5000);
  const fresh=JSON.parse(JSON.stringify(asset));
  fresh.metadata.apt_policy.checked_at="new";
  fresh.remediation_readiness.apt_refresh.status="completed";
  context.fetch=async()=>({ok:true,text:async()=>JSON.stringify({items:[fresh]})});
  await timer.callback();
  assert.match(elements.assetsRows.innerHTML,/Данные APT обновлены/);
  assert.match(elements.remediationPlans.innerHTML,/Данные APT изменились/);
  assert.equal(timer.delay,30000);
});

test("every navigation link selects exactly one page, unknown routes open overview", () => {
  const {context} = dashboard(false);
  const pages = Array.from(html.matchAll(/data-page="([^"]+)"/g), m => ({dataset:{page:m[1]}}));
  const links = Array.from(html.match(/<nav[^>]*>([\s\S]*?)<\/nav>/)[1].matchAll(/href="(#[^"]+)"/g), m => ({
    hash:m[1], setAttribute(){this.current=true;}, removeAttribute(){this.current=false;}
  }));
  assert.equal(pages.length, 9);
  assert.deepEqual(links.map(a => a.hash).sort(), pages.map(p => "#" + p.dataset.page).sort());
  context.document.querySelectorAll = selector => selector === "[data-page]" ? pages : links;
  context.window.scrollTo = () => {};
  for (const hash of [...links.map(a => a.hash), "#unknown"]) {
    context.location = {hash};
    context.routePage();
    const expected = hash === "#unknown" ? "#overview" : hash;
    assert.deepEqual(pages.filter(p => !p.hidden).map(p => "#" + p.dataset.page), [expected]);
    assert.deepEqual(links.filter(a => a.current).map(a => a.hash), [expected]);
  }
});

test("plan search displays only one plan and a missing link never opens a different plan", () => {
  const {context, elements} = dashboard(false);
  const plans = ["alpha","beta"].map(name => ({
    plan_id:name, asset:{hostname:name}, items:[{package:"pkg-"+name, vulnerabilities:[{vulnerability_id:"DEMO-"+name}]}]
  }));
  context.renderRemediationPlans(plans);
  assert.match(elements.remediationPlans.innerHTML, /<details class="package">/);
  assert.doesNotMatch(elements.remediationPlans.innerHTML, /pkg-beta/);
  elements.planFilter.value = "demo-beta";
  elements.planFilter.input();
  assert.match(elements.remediationPlans.innerHTML, /pkg-beta/);
  assert.doesNotMatch(elements.remediationPlans.innerHTML, /pkg-alpha/);
  context.location = {hash:"#plans/missing"};
  context.document.querySelectorAll = () => [{dataset:{page:"plans"},removeAttribute(){}}];
  context.window.scrollTo = () => {};
  context.routePage();
  assert.match(elements.remediationPlans.innerHTML, /Этого плана нет/);
});

test("simulation shows dependencies before approval and hides approval after expiry", async () => {
  for (const year of [2000,2099]) {
    const {context,elements} = dashboard(false);
    context.fetch = async (_, options) => {
      assert.notEqual(options.method, "POST");
      return {ok:true,text:async () => JSON.stringify({
        status:"passed", expires_at:year+"-01-01T00:00:00Z", simulation_id:"s1",
        result:{transaction:[{package:"dependency",current_version:"1",target_version:"2",action:"upgrade"}]}
      })};
    };
    await context.loadPlanSimulation("p");
    const markup = elements["simulation-p"].innerHTML;
    assert.match(markup, /dependency.*1 → 2/);
    assert.match(markup, /<details class="technical">/);
    assert.equal(markup.includes("Согласовать симуляцию"), year === 2099);
  }
});

test("Russian labels preserve API types and archive links", () => {
  const {context,elements}=dashboard(false);
  assert.match(html,/href="#history">Архив топологий/);
  assert.match(html,/href="#findings">Уязвимости/);
  assert.match(html,/Оценка топологии нейросетью/);
  const nodes=[{id:1,type:"firewall"},{id:2,type:"host"}];
  context.renderTopologyGraph({nodes,edges:[]});
  assert.match(elements.topologyGraph.innerHTML,/Межсетевой экран/);
  assert.match(elements.topologyGraph.innerHTML,/Устройство/);
  assert.equal(nodes[0].type,"firewall");
  assert.equal(context.changeValue("Host"),"Устройство");
  assert.equal(context.deviceType("custom"),"custom");
  assert.equal(context.diagnosticText("Хосты без Firewall и IDS/IPS"),"В топологии отсутствуют межсетевой экран и IDS/IPS");
});

test("overview counts only vulnerabilities in mixed results", () => {
  const {context,elements}=dashboard(false);
  context.document.getElementById("severityBar").style={};
  context.renderOverview({open_findings:10,findings_by_type:{vulnerability:3,service_detection:7}});
  assert.equal(elements.findingsTotal.textContent,3);
  assert.match(elements.sources.textContent,/Службы: 7/);
  context.renderOverview({open_findings:7,findings_by_type:{service_detection:7}});
  assert.equal(elements.findingsTotal.textContent,0);
});
