/* ---------- effective-policy-resolver ---------- */
const EFF={allow:'Allow',deny:'Deny','no-match':'No match',conditional:'Conditional','not-applicable':'Not applicable'};
const vlow=v=>String(v||'').toLowerCase();
function eprText(t){
  return String(t||'').split(/\n\s*\n/).filter(x=>x.trim()).map(par=>{
    let out='',buf=[],items=[],lt='ul';
    const fp=()=>{if(buf.length){out+=`<p>${md(buf.join(' '))}</p>`;buf=[];}};
    const fl=()=>{if(items.length){out+=`<${lt}>${items.map(x=>`<li>${md(x)}</li>`).join('')}</${lt}>`;items=[];}};
    par.split('\n').forEach(l=>{const m=l.match(/^\s*(?:([-•])|(\d+)[.)])\s+(.*)$/);if(m){const t=m[1]?'ul':'ol';if(items.length&&t!==lt)fl();fp();lt=t;items.push(m[3]);}else if(l.trim()){fl();buf.push(l.trim());}});
    fp();fl();return out;}).join('');
}
function eprStack(s,i){
  const path=(s.ou_path||[]).map(x=>`<span>${md(x)}</span>`).join('<i aria-hidden="true">›</i>');
  return `<div class="es-left"><div class="es-head"><span class="k">Decision ${i+1}</span><h3>${md(s.question)}</h3>
    <dl class="es-meta"><dt>Principal</dt><dd>${md(s.principal)}</dd><dt>Via</dt><dd>${md(s.via)}</dd><dt>Action</dt><dd><code>${esc(s.action)}</code></dd><dt>Resource</dt><dd>${md(s.resource)}</dd><dt>Account</dt><dd>${md(s.account)}</dd></dl>
    ${path?`<div class="es-path"><span class="k">OU path</span>${path}</div>`:''}</div>
    <div class="es-verdict"><span class="vd vd-${vlow(s.verdict)}">${esc(s.verdict)}</span><p>${md(s.explanation)}</p></div>
    ${s.condition_context?`<div class="es-cond"><span class="k">Condition keys and how they were resolved</span>${eprText(s.condition_context)}</div>`:''}</div>
    <div class="es-right"><span class="k">Permission stack, in evaluation order</span><ol class="es-stack">${(s.layers||[]).map((l,j)=>`<li class="gate g-${esc(l.effect)}"><span class="g-n" aria-hidden="true">${j+1}</span><div class="g-body"><div class="g-top"><b>${md(l.name)}</b>${l.level?`<span class="g-lvl">${md(l.level)}</span>`:''}<span class="g-eff">${esc(EFF[l.effect]||l.effect)}</span></div>${l.statement?`<code class="g-st">${esc(l.statement)}</code>`:''}<p>${md(l.detail)}</p></div></li>`).join('')}</ol></div>`;
}
const PC={ok:['pc-ok','✓'],no:['pc-no','✕'],unk:['pc-unk','?'],inv:['pc-inv','•']};
function eprPolicy(s,i){
  const ids=a=>[...new Set((a||[]).flatMap(x=>x.ids))];
  const sat=ids(s.sat_items);
  const unsat=ids(s.unsat_items).filter(x=>!sat.includes(x));
  const unk=ids(s.unknown_items).filter(x=>!sat.includes(x)&&!unsat.includes(x));
  const inv=ids(s.focus_items).filter(x=>!sat.includes(x)&&!unsat.includes(x)&&!unk.includes(x));
  return {i,sat,unsat,unk,inv,focus:s.focus||sat[0]||inv[0]||unsat[0]||null,
    satItems:s.sat_items||[],unsatItems:s.unsat_items||[],unkItems:s.unknown_items||[],invItems:s.focus_items||[],
    title:`Decision ${i+1} on the map`};
}
function eprContext(Q){
  if(!Q)return '<p class="hint">Pick a decision above to see where its condition holds.</p>';
  const row=(it,k)=>`<button type="button" class="pick" ${it.ids.length?`data-sel="${esc(it.ids[0])}"`:'disabled'}><span class="pc ${PC[k][0]}" aria-hidden="true">${PC[k][1]}</span><span><b>${md(it.text)}</b>${it.ids.length?'':'<span class="d">Not drawn on this map.</span>'}</span></button>`;
  const cond=Q.satItems.length||Q.unsatItems.length||Q.unkItems.length;
  const grp=(h,items,k)=>items.length?`<h4 class="pc-h">${h}</h4>${items.map(it=>row(it,k)).join('')}`:'';
  return `<div class="eyebrow">Condition on the map</div><h3>${esc(Q.title)}</h3>
    <p class="ctx-intro">${cond?'A solid green outline with ✓ can satisfy the condition, a dashed outline with ✕ cannot, and a dotted outline with ? is unknown. Blue outlines mark what the decision runs through. Everything else is dimmed.':'No condition decides this request, so the verdict is the same from every place on the map. The blue outlines mark what the decision runs through.'}</p>
    ${grp('Can satisfy it',Q.satItems,'ok')}${grp('Cannot satisfy it',Q.unsatItems,'no')}${grp('Unknown',Q.unkItems,'unk')}${grp('Involved in this decision',Q.invItems,'inv')}`;
}
function eprDetailExtra(n,S){
  const rows=S.map((s,i)=>{const P=eprPolicy(s,i);const k=P.sat.includes(n.id)?'ok':P.unsat.includes(n.id)?'no':P.unk.includes(n.id)?'unk':P.inv.includes(n.id)?'inv':null;if(!k)return '';
    const lead={ok:'Can satisfy',no:'Cannot satisfy',unk:'Unknown whether it can satisfy',inv:'Involved in'}[k];
    return `<li><span class="pc ${PC[k][0]}" aria-hidden="true">${PC[k][1]}</span><span><b>${lead} decision ${i+1}.</b> ${md(s.question)}</span></li>`;}).filter(Boolean);
  return rows.length?`<h4>Decisions that involve this element</h4><ul class="pc-list">${rows.join('')}</ul>`:'';
}
function eprCots(C){
  if(!C||!C.matrix)return '';
  const K=[['scp_chain','SCP chain'],['rcp','RCP'],['boundaries','Boundary'],['session_policies','Session'],['permission_sets','Perm. sets'],['resource_policies','Resource'],['kms_endpoint','KMS, endpoint'],['conditions','Conditions'],['network_correlation','Network ↔ map'],['unknown_context','Unknowns'],['who_can','Who can'],['what_if','What if'],['explanation','Trace'],['offline_local','Local']];
  const G={yes:['r-yes','●'],partial:['r-part','◐'],no:['r-no','○'],unknown:['r-unk','?']};
  const cell=(lv,t)=>{const g=G[lv]||G.unknown;return `<td class="rc ${g[0]}" title="${esc(t)}: ${esc(lv||'unknown')}">${g[1]}<span class="vh"> ${esc(lv||'unknown')}</span></td>`;};
  const F=C.verified_facts||[];
  return `<div class="sub" id="epr-cots">Compared with commercial and open-source tools</div><div class="epr-cots-sum">${eprText(C.summary)}</div>
   <div class="cmp-legend"><span><i class="r-yes">●</i> yes</span><span><i class="r-part">◐</i> partial</span><span><i class="r-no">○</i> no</span><span><i class="r-unk">?</i> not in public material</span><span class="muted">The last row is the resolver as planned.</span></div>
   <div class="tbl-wrap"><table class="tbl cmp"><thead><tr><th>Tool</th>${K.map(k=>`<th>${esc(k[1])}</th>`).join('')}<th>Price</th></tr></thead><tbody>${C.matrix.map(r=>`<tr${/resolver|\bEPR\b/i.test(r.tool)?' class="self"':''}><td class="topic" title="${esc(r.deployment||'')}"><b>${md(r.tool)}</b><span class="dep">${md(r.category||'')}</span></td>${K.map(k=>cell((r.caps||{})[k[0]],k[1])).join('')}<td class="price">${md(r.pricing||'')}</td></tr>`).join('')}</tbody></table></div>
   <div class="cmp-cols"><div><div class="sub">Positioning</div><div class="epr-pos">${eprText(C.positioning)}</div></div><div><div class="sub">Recommendation</div>${eprText(C.recommendation)}</div></div>
   <div class="cmp-cols"><div><div class="sub">What the resolver adds</div>${ul(C.epr_unique,'gap-list')}</div><div><div class="sub">Where commercial tools are ahead</div>${ul(C.cots_better,'gap-list')}</div></div>
   <div class="cmp-cols"><div><div class="sub">When to buy instead</div>${eprText(C.when_to_buy)}</div><div><div class="sub">How they fit together</div>${eprText(C.complement)}</div></div>
   ${F.length?`<details class="epr-facts"><summary>${F.length} verified facts behind the comparison</summary><ul class="facts">${F.map(f=>`<li>${md(f.fact)}<br><a href="${esc(f.source)}" target="_blank" rel="noopener">${esc(String(f.source).replace(/^https?:\/\//,''))}</a></li>`).join('')}</ul></details>`:''}`;
}
function renderEPR(E){
  if(!E||!$('epr-body'))return;
  if($('epr-summary'))$('epr-summary').innerHTML=md(E.summary);
  const S=(E.mock&&E.mock.scenarios)||[];
  const tbl=(head,rows,cls)=>`<div class="tbl-wrap"><table class="tbl${cls?' '+cls:''}"><thead><tr>${head.map(x=>`<th>${esc(x)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
  const paras=eprText;
  const fold=(id,title,n,body)=>`<details class="epr-more" id="${id}"><summary>${esc(title)}<span class="n">${n}</span></summary>${body}</details>`;
  const toc=[['epr-demo','Try it'],['epr-layers','Evaluation model'],['epr-xacct','Cross-account and Identity Center'],['epr-conditions','Condition keys'],['epr-queries','Questions and views'],['epr-engine','Engine and data'],['epr-checks','Checks'],...(E.cots?[['epr-cots','Commercial tools']]:[]),['epr-phases','Phases'],['epr-call','Your call']];
  let h=`<nav class="epr-toc" aria-label="In this section">${toc.map(t=>`<a href="#${t[0]}">${t[1]}</a>`).join('')}</nav>`;
  h+=`<div class="epr-top"><div><div class="sub">Why effective permissions are hard</div>${ul(E.why_hard,'gap-list')}</div><aside class="epr-v1"><span class="k">Relation to version 1</span>${paras(E.relation_to_v1)}</aside></div>`;
  h+=`<div class="sub" id="epr-demo">Try it: three decisions in the sample organization</div>
   <div class="epr-demo">
     <div class="epr-tabs" role="tablist" aria-label="Sample decisions">${S.map((s,i)=>`<button type="button" role="tab" class="epr-tab" id="epr-tab-${i}" data-i="${i}" aria-selected="false" aria-controls="epr-stage"><span class="vd vd-${vlow(s.verdict)}">${esc(s.verdict)}</span><span class="t">${md(s.question)}</span></button>`).join('')}</div>
     <div class="epr-stage" id="epr-stage" role="tabpanel" aria-live="polite"></div>
     <div class="map-frame" id="frame-epr">
       <div class="map-toolbar"><div class="seg" id="seg-epr" role="group" aria-label="Condition map view"></div><span class="sample">sample data · invented organization</span></div>
       <div class="map-scroll"><svg id="eprmap" class="cmap" viewBox="0 0 1200 910" role="group" aria-label="Organization map highlighting where the selected decision's condition holds"></svg></div>
       <div class="map-panels"><div class="panel" id="epr-detail" aria-live="polite"></div><div class="panel" id="epr-context"></div></div>
     </div>
   </div>`;
  h+=`<div class="sub" id="epr-layers">Evaluation model, in order</div>`+tbl(['#','Layer','Applies to','Rule','Inheritance','Exemptions'],(E.layers||[]).slice().sort((a,b)=>a.order-b.order).map(l=>`<tr><td class="id">${esc(l.order)}</td><td class="topic">${md(l.name)}</td><td class="alt">${md(l.applies_to)}</td><td class="why">${md(l.rule)}</td><td class="alt">${md(l.inheritance||'')}</td><td class="alt">${md(l.exemptions||'')}</td></tr>`));
  h+=`<div class="cmp-cols" id="epr-xacct"><div><div class="sub">Cross-account access</div>${paras(E.cross_account)}</div><div><div class="sub">Identity Center</div>${paras(E.identity_center)}</div></div>`;
  h+=`<div class="sub" id="epr-conditions">Condition keys it resolves on the map</div>`+tbl(['Key','Meaning','Present when','Resolved from the inventory','On the map'],(E.conditions||[]).map(c=>`<tr><td class="topic"><code>${esc(c.key)}</code></td><td class="why">${md(c.meaning)}</td><td class="alt">${md(c.present_when)}</td><td class="alt">${md(c.resolved_from)}</td><td class="why">${md(c.map_correlation)}</td></tr>`));
  const MC=E.map_correlation||{views:[]};
  h+=`<div class="cmp-cols"><div><div class="sub">Condition traps</div>${ul(E.condition_traps,'gap-list')}</div><div><div class="sub">Linking decisions and the map</div><p>${md(MC.summary)}</p><div class="views one">${(MC.views||[]).map(v=>`<div class="view"><h4>${md(v.name)}</h4><p>${md(v.shows)}</p>${ul(v.interactions)}</div>`).join('')}</div></div></div>`;
  h+=`<div class="sub" id="epr-queries">Questions it answers</div><div class="epr-q">${(E.queries||[]).map(q=>`<div class="eq"><span class="k">${esc(q.name)}</span><h4>${md(q.question)}</h4><pre class="eq-ex">${esc(q.example)}</pre><p>${md(q.output)}</p></div>`).join('')}</div>`;
  h+=`<div class="sub">Views</div><div class="views">${(E.views||[]).map(v=>`<div class="view"><h4>${md(v.name)}</h4><p>${md(v.shows)}</p>${ul(v.interactions)}</div>`).join('')}</div>`;
  h+=`<div class="sub" id="epr-engine">Engine</div><div class="analyses">${(E.engine||[]).map((e,i)=>`<div class="analysis"><h4>${i+1}. ${md(e.stage)}</h4><p>${md(e.what)}</p>${ul(e.details)}</div>`).join('')}</div>`;
  h+=fold('epr-data','Data it needs',(E.data_needed||[]).length+' sources',tbl(['Source','Calls','Notes'],(E.data_needed||[]).map(d=>`<tr><td class="topic">${md(d.source)}</td><td class="alt">${md(d.calls)}</td><td class="why">${md(d.notes||'')}</td></tr>`)));
  h+=fold('epr-checks','Checks',(E.checks||[]).length+' checks, CM-EPR-001 to CM-EPR-'+String((E.checks||[]).length).padStart(3,'0'),tbl(['ID','Check','Severity','Logic'],(E.checks||[]).map(c=>`<tr><td class="id">${esc(c.id)}</td><td>${md(c.title)}</td><td>${sevPill(vlow(c.severity))}</td><td class="logic">${md(c.logic)}</td></tr>`)));
  h+=`<div class="cmp-cols"><div><div class="sub">How it is validated</div>${ul(E.validation)}</div><div><div class="sub">Limits</div>${ul(E.limitations)}</div></div>`;
  h+=eprCots(E.cots);
  h+=fold('epr-prior','Prior art in detail',(E.prior_art||[]).length+' tools and studies',tbl(['Tool','Resolves','Misses'],(E.prior_art||[]).map(p=>`<tr><td class="topic">${md(p.tool)}</td><td class="why">${md(p.resolves)}</td><td class="alt">${md(p.misses)}</td></tr>`)));
  h+=`<div class="sub" id="epr-phases">Phases after version 1</div><ol class="phases">${(E.phases||[]).map((ph,i)=>`<li class="phase"><div class="pn">E${i}</div><div><h3>${md(ph.name)}</h3><p class="goal">${md(ph.goal)}</p></div><div class="deliv">${ul(ph.deliverables)}<div class="done"><span class="k">Done when</span>${md(ph.exit_criteria)}</div></div></li>`).join('')}</ol>`;
  h+=`<div class="sub">Risks</div><div class="risks">${(E.risks||[]).map(r=>`<div class="risk"><h4>${md(r.risk)}</h4><p><b>Mitigation:</b> ${md(r.mitigation)}</p></div>`).join('')}</div>`;
  h+=`<div class="sub" id="epr-call">Your call</div><div class="questions">${(E.open_questions||[]).map(q=>`<div class="q"><h4>${md(q.question)}</h4><ul>${(q.options||[]).map((o,i)=>`<li class="${i===q.rec_index?'rec':''}">${md(o)}</li>`).join('')}</ul><p class="why">${md(q.recommendation)}</p></div>`).join('')}</div>`;
  const F=E.verified_facts||[];
  if(F.length)h+=`<details class="epr-facts"><summary>${F.length} verified facts behind this section</summary><ul class="facts">${F.map(f=>`<li>${md(f.fact)}<br><a href="${esc(f.source)}" target="_blank" rel="noopener">${esc(String(f.source).replace(/^https?:\/\//,''))}</a></li>`).join('')}</ul></details>`;
  $('epr-body').innerHTML=h;
  const cfg=JSON.parse(ORG_MAP_JSON);
  Object.assign(cfg,{id:'epr',svg:'eprmap',seg:'seg-epr',detail:'epr-detail',context:'epr-context',defaultSel:null,
    views:[{key:'policy',label:'Condition on the map'},{key:'network',label:'Network hub'},{key:'org',label:'Organization'}],
    policyHTML:eprContext,detailExtra:n=>eprDetailExtra(n,S)});
  MAPS.epr=createMap(cfg);
  const tabs=[...$('epr-body').querySelectorAll('.epr-tab')];
  const show=i=>{tabs.forEach(b=>b.setAttribute('aria-selected',String(+b.dataset.i===i)));$('epr-stage').setAttribute('aria-labelledby','epr-tab-'+i);$('epr-stage').innerHTML=eprStack(S[i],i);MAPS.epr.setPolicy(eprPolicy(S[i],i));};
  $('epr-body').querySelector('.epr-tabs').addEventListener('click',ev=>{const b=ev.target.closest('.epr-tab');if(b)show(+b.dataset.i);});
  $('epr-body').querySelector('.epr-tabs').addEventListener('keydown',ev=>{if(ev.key!=='ArrowRight'&&ev.key!=='ArrowLeft')return;const cur=tabs.findIndex(b=>b.getAttribute('aria-selected')==='true');const nx=(cur+(ev.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;show(nx);tabs[nx].focus();});
  if(S.length){const c=S.findIndex(s=>s.verdict==='CONDITIONAL');show(c>=0?c:0);}
}
