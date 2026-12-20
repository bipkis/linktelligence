const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const html = fs.readFileSync(__dirname + "/index.html", "utf8");
const ctx = vm.createContext({window:{},document:{getElementById:()=>({addEventListener(){}})}});
vm.runInContext(html.split("<script>")[1].split("</script>")[0],ctx);

test("show independent percentages against link speed, not hardware maximum",()=>{
 const asset={hostname:"<bad>",metadata:{network_sample:{interfaces:[
  {name:"eth0",speed_mbps:100,max_supported_mbps:1000,rx_mbps:80,tx_mbps:45},
  {name:"<veth>",kind:"virtual"}
 ]}}};
 const panel=ctx.trafficPanel(asset);
 assert.match(panel,/80%/);
 assert.match(panel,/45%/);
 assert.doesNotMatch(panel,/125%|<bad>|<veth>/);
 assert.match(panel,/Виртуальные интерфейсы/);
 assert.match(ctx.agentDetails(asset),/Интерфейсы и трафик/);
});

test("unknown speed, no traffic and missing data remain distinct",()=>{
 assert.equal(ctx.directionCell(null,100),"—");
 assert.equal(ctx.directionCell(10,null),"10");
 assert.match(ctx.directionCell(0,100),/0%/);
 assert.equal(ctx.trafficPanel({}),"");
 assert.doesNotMatch(ctx.agentDetails({}),/Интерфейсы и трафик/);
});

test("monitor evaluates thresholds independently and distinguishes unavailable counters",()=>{
 assert.match(ctx.netCard("RX",80,100,"green"),/Высокая/);
 assert.match(ctx.netCard("TX",95,100,"blue"),/Критическая/);
 assert.match(ctx.netCard("TX",null,100,"blue"),/неизвестна/);
 assert.match(ctx.netCard("TX",0,100,"blue"),/0%/);
 assert.match(ctx.netCard("TX",10,null,"blue"),/неизвестна/);
});

test("snapshot shows telemetry scope, escapes names and clears old readings",()=>{
 const panel={};
 ctx.document.getElementById=()=>panel;
 const r={node_id:2,hostname:"<host>",interface:"ens33",rx_mbps:0,tx_mbps:1,reason:"unconfirmed"};
 const metrics={nodes:[r],applied_edges:0};
 const snapshot={diagnostics:{interface_metrics:metrics}};
 ctx.nodeMetrics(snapshot,"test");
 assert.match(panel.innerHTML,/Связь не подтверждена/);
 assert.doesNotMatch(panel.innerHTML,/<host>/);
 Object.assign(r,{applied:true,source:1,target:2});
 metrics.applied_edges=1;
 ctx.nodeMetrics(snapshot,"test");
 assert.match(panel.innerHTML,/В модели · 1 ↔ 2/);
 ctx.nodeMetrics({},"test");
 assert.equal(panel.hidden,true);
 assert.equal(panel.innerHTML,"");
});

test("risk v2 separates zero, unknown, old snapshots and rule disagreement",()=>{
 assert.match(ctx.riskPanel(null),/не сохранена/);
 assert.equal(ctx.riskLabel(0),"Низкий · 0");
 assert.equal(ctx.riskLabel(null),"Недостаточно данных");
 const partial={categories:{load:{reason:"measurements"},spof:{reason:"inferred"}}};
 assert.match(ctx.riskPanel(partial),/измерения скорости/);
 assert.match(ctx.riskPanel(partial),/расчётные связи/);
 const result=ctx.riskPanel({...partial,status:"evaluated",predicted_class:3,rule_class:2,version:"<tag>"});
 assert.match(result,/Критический · 3/);
 assert.match(result,/проверка расхождения/);
 assert.doesNotMatch(result,/<tag>/);
});
