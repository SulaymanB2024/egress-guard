// Conservative paired wall-clock gate for the *isolated prototype*. Never
// substitute this for the shared measure worker's load-invariant/full-product
// qualification. CI is the distribution-free rank interval of per-round
// paired differences; a fixed sample size avoids repeated-look stopping.
import os from "node:os";
import {medianInterval} from "../lib/stats.mjs";

export function resultForPairs(pairs) {
  if(!Array.isArray(pairs)||pairs.length<30||pairs.some(p=>!Array.isArray(p)||p.length!==2||!p.every(v=>Number.isFinite(v)&&v>0)))
    return {converged:false,pass:false,n:pairs?.length||0,reason:"incomplete pairs"};
  const baseline=medianInterval(pairs.map(p=>p[0])),managed=medianInterval(pairs.map(p=>p[1]));
  const sorted=pairs.map(p=>p[1]-p[0]).sort((a,b)=>a-b),n=sorted.length;
  // Exact binomial order-statistic interval (under independent pairs).
  // P[Bin(n,.5)<=k] <= .025 on each tail, conservatively including ties.
  let mass=2**(-n),sum=mass,k=0;
  while(k<n/2) {
    const next=mass*(n-k)/(k+1);
    if(sum+next>0.025) break;
    sum+=next;mass=next;k++;
  }
  const low=sorted[k],high=sorted[n-1-k],width=high-low;
  const median=n%2?sorted[(n-1)/2]:(sorted[n/2-1]+sorted[n/2])/2;
  const converged=width<=5;
  return {baseline,managed,delta:{median,low,high,width},n,converged,pass:converged&&high<=3};
}
function quietGuest() { return os.loadavg()[0]<=os.availableParallelism()/2; }
export async function pairedCost(baseline,managed,pages,{rounds=200,startQuietMonitor=false}={}) {
  // A host monitor must run for the whole container command, not a one-time
  // assertion. The container cannot see the macOS scheduler's load average.
  if(!startQuietMonitor||!quietGuest()) return {qualified:false,converged:false,pass:false,reason:"quiet host/guest gate unavailable"};
  if(!Number.isSafeInteger(rounds)||rounds<30||rounds>500) throw Error("rounds must be 30..500");
  const samples=Object.fromEntries(Object.keys(pages).map(k=>[k,[]]));
  async function take(arm,url) {
    if(!quietGuest())throw Error("guest one-minute load exceeded half its cores");
    const row=await arm.load(url);
    if(!quietGuest())throw Error("guest one-minute load exceeded half its cores");
    if(!row.ok)throw Error("incomplete page-load pair");
    return row.ms;
  }
  try {
    for(let i=0;i<3;i++) for(const url of Object.values(pages)) {
      await take(baseline,url);await take(managed,url);
    }
    for(let i=0;i<rounds;i++) for(const [name,url] of Object.entries(pages)) {
      let before,after;
      if(i%2===0){before=await take(baseline,url);after=await take(managed,url);}
      else{after=await take(managed,url);before=await take(baseline,url);}
      samples[name].push([before,after]);
    }
    const byPage=Object.fromEntries(Object.entries(samples).map(([name,pairs])=>[name,resultForPairs(pairs)]));
    const converged=Object.values(byPage).every(x=>x.converged);
    return {qualified:true,rounds,converged,pass:converged&&Object.values(byPage).every(x=>x.pass),byPage};
  } catch(error) {
    return {qualified:false,converged:false,pass:false,reason:error.message,completed:Object.fromEntries(Object.entries(samples).map(([k,v])=>[k,v.length]))};
  }
}
