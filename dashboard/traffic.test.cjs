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
