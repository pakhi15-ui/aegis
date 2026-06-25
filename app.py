from flask import Flask, jsonify, request, render_template_string
from core.autonomy_policy import AutonomyPolicyEngine, TaskAssessment, RiskTier
from core.cost_router import CostAwareRouter, TaskProfile
from core.observability import ObservabilityLayer
import uuid, time

app = Flask(__name__)

# --- Global State ---
policy = AutonomyPolicyEngine()
router = CostAwareRouter()
obs = ObservabilityLayer()
pending_approvals = []

HTML = '''
<!DOCTYPE html>
<html>
<head>
  <title>AEGIS Control Room</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { background: #0a0e1a; color: #e0e6ff; font-family: 'Courier New', monospace; }
    h1 { text-align: center; padding: 20px; color: #00d4ff; font-size: 2em; letter-spacing: 4px; text-shadow: 0 0 20px #00d4ff; }
    .subtitle { text-align: center; color: #4a5568; margin-bottom: 30px; letter-spacing: 2px; }

    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; padding: 20px; }
    .card { background: #111827; border: 1px solid #1e3a5f; border-radius: 12px; padding: 20px; }
    .card h2 { color: #00d4ff; margin-bottom: 15px; font-size: 0.9em; letter-spacing: 2px; border-bottom: 1px solid #1e3a5f; padding-bottom: 10px; }

    .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; padding: 0 20px 20px; }
    .stat { background: #111827; border: 1px solid #1e3a5f; border-radius: 12px; padding: 15px; text-align: center; }
    .stat .num { font-size: 2em; color: #00d4ff; font-weight: bold; }
    .stat .label { font-size: 0.7em; color: #4a5568; margin-top: 5px; letter-spacing: 1px; }

    input, select { width: 100%; padding: 8px 12px; margin: 6px 0; background: #0a0e1a; border: 1px solid #1e3a5f; border-radius: 6px; color: #e0e6ff; font-family: monospace; }
    button { width: 100%; padding: 10px; margin-top: 10px; background: #00d4ff; color: #0a0e1a; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; font-family: monospace; letter-spacing: 1px; }
    button:hover { background: #00a8cc; }
    button.approve { background: #00ff88; }
    button.deny { background: #ff4444; color: white; }

    .log { height: 300px; overflow-y: auto; font-size: 0.75em; }
    .event { padding: 6px 8px; border-bottom: 1px solid #1a2744; display: flex; gap: 10px; align-items: center; }
    .event:hover { background: #1a2744; }
    .badge { padding: 2px 8px; border-radius: 4px; font-size: 0.7em; font-weight: bold; white-space: nowrap; }
    .grant { background: #064e3b; color: #00ff88; }
    .denial { background: #7f1d1d; color: #ff4444; }
    .autonomy { background: #1e3a5f; color: #00d4ff; }
    .routing { background: #312e81; color: #a78bfa; }
    .complete { background: #064e3b; color: #00ff88; }
    .override { background: #78350f; color: #fbbf24; }
    .failed { background: #7f1d1d; color: #ff4444; }

    .level-out { color: #00ff88; }
    .level-on  { color: #fbbf24; }
    .level-in  { color: #ff4444; }

    .approval-card { background: #1a0a00; border: 1px solid #ff4444; border-radius: 8px; padding: 12px; margin-bottom: 10px; }
    .approval-card p { font-size: 0.8em; color: #fbbf24; margin-bottom: 8px; }
    .btn-row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }

    .label-text { font-size: 0.75em; color: #4a5568; margin-top: 8px; }
  </style>
</head>
<body>
  <h1>⬡ AEGIS CONTROL ROOM</h1>
  <p class="subtitle">AGENT GOVERNANCE & ECONOMIC ORCHESTRATION SYSTEM</p>

  <div class="stats">
    <div class="stat"><div class="num" id="total">0</div><div class="label">TOTAL EVENTS</div></div>
    <div class="stat"><div class="num" id="blocked">0</div><div class="label">BLOCKED ACTIONS</div></div>
    <div class="stat"><div class="num" id="spent">$0.00</div><div class="label">COST SPENT</div></div>
    <div class="stat"><div class="num" id="saved">0%</div><div class="label">COST SAVED</div></div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>⚡ DISPATCH TASK</h2>
      <div class="label-text">TASK DESCRIPTION</div>
      <input id="desc" type="text" placeholder="e.g. delete production database" />
      <div class="label-text">AGENT</div>
      <select id="agent">
        <option value="triage_sentinel">Triage Sentinel</option>
        <option value="executor_agent">Executor Agent</option>
        <option value="monitor_agent">Monitor Agent</option>
        <option value="audit_agent">Audit Agent</option>
      </select>
      <div class="label-text">RISK TIER</div>
      <select id="risk">
        <option value="LOW">LOW</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="HIGH">HIGH</option>
        <option value="CRITICAL">CRITICAL</option>
      </select>
      <div class="label-text">COMPLEXITY (0.0 - 1.0)</div>
      <input id="complexity" type="number" min="0" max="1" step="0.1" value="0.5" />
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:8px;">
        <label style="font-size:0.75em;color:#4a5568;display:flex;align-items:center;gap:6px;">
          <input type="checkbox" id="reversible" checked /> REVERSIBLE
        </label>
        <label style="font-size:0.75em;color:#4a5568;display:flex;align-items:center;gap:6px;">
          <input type="checkbox" id="reasoning" /> REQUIRES REASONING
        </label>
      </div>
      <button onclick="dispatch()">▶ DISPATCH TASK</button>
    </div>

    <div class="card">
      <h2>🔴 PENDING APPROVALS</h2>
      <div id="approvals"><p style="color:#4a5568;font-size:0.8em;">No pending approvals</p></div>
    </div>

    <div class="card" style="grid-column: span 2;">
      <h2>📋 LIVE AUDIT LOG</h2>
      <div class="log" id="log"></div>
    </div>
  </div>

<script>
async function dispatch() {
  const res = await fetch('/dispatch', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      description: document.getElementById('desc').value || 'unnamed task',
      agent_id: document.getElementById('agent').value,
      risk: document.getElementById('risk').value,
      complexity: parseFloat(document.getElementById('complexity').value),
      reversible: document.getElementById('reversible').checked,
      requires_reasoning: document.getElementById('reasoning').checked
    })
  });
  await refresh();
}

async function approve(task_id) {
  await fetch('/approve', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({task_id, approved: true}) });
  await refresh();
}

async function deny(task_id) {
  await fetch('/approve', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({task_id, approved: false}) });
  await refresh();
}

async function refresh() {
  const res = await fetch('/state');
  const d = await res.json();

  document.getElementById('total').textContent = d.summary.total_events;
  document.getElementById('blocked').textContent = d.summary.blocked_actions;
  document.getElementById('spent').textContent = '$' + d.savings.total_spent.toFixed(4);
  document.getElementById('saved').textContent = d.savings.savings_percent + '%';

  const log = document.getElementById('log');
  log.innerHTML = [...d.events].reverse().map(e => `
    <div class="event">
      <span class="badge ${e.event_type.replace('_','')}">${e.event_type.toUpperCase()}</span>
      <span style="color:#4a5568">${e.event_id}</span>
      <span style="color:#a78bfa">${e.agent_id}</span>
      <span style="color:#e0e6ff;flex:1">${e.task_id} — ${JSON.stringify(e.details).slice(0,80)}</span>
    </div>
  `).join('');

  const appDiv = document.getElementById('approvals');
  if (d.pending.length === 0) {
    appDiv.innerHTML = '<p style="color:#4a5568;font-size:0.8em;">No pending approvals</p>';
  } else {
    appDiv.innerHTML = d.pending.map(p => `
      <div class="approval-card">
        <p>⚠ <b>${p.agent_id}</b> wants to: ${p.description}</p>
        <p style="color:#ff4444">Risk: ${p.risk} | Task: ${p.task_id}</p>
        <div class="btn-row">
          <button class="approve" onclick="approve('${p.task_id}')">✓ APPROVE</button>
          <button class="deny" onclick="deny('${p.task_id}')">✗ DENY</button>
        </div>
      </div>
    `).join('');
  }
}

setInterval(refresh, 2000);
refresh();
</script>
</body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(HTML)

@app.route('/dispatch', methods=['POST'])
def dispatch():
    data = request.json
    task_id = 't' + str(uuid.uuid4())[:6]
    agent_id = data['agent_id']
    risk_map = {'LOW': RiskTier.LOW, 'MEDIUM': RiskTier.MEDIUM, 'HIGH': RiskTier.HIGH, 'CRITICAL': RiskTier.CRITICAL}

    assessment = TaskAssessment(
        task_id=task_id,
        description=data['description'],
        risk_tier=risk_map[data['risk']],
        confidence=1.0 - (data['complexity'] * 0.3),
        reversible=data['reversible'],
        blast_radius='external' if data['risk'] in ['HIGH','CRITICAL'] else 'self'
    )

    decision = policy.evaluate(assessment)
    obs.log('autonomy_decision', agent_id, task_id, {
        'autonomy_level': decision.autonomy_level.value,
        'reason': decision.reason,
        'description': data['description']
    })

    profile = TaskProfile(
        task_id=task_id,
        description=data['description'],
        complexity=data['complexity'],
        requires_reasoning=data['requires_reasoning'],
        requires_creativity=False,
        estimated_tokens=800
    )
    route = router.route(profile)
    obs.log('model_routing', agent_id, task_id, {
        'model': route.model_name,
        'cost': round(route.estimated_cost, 6)
    })

    if decision.requires_approval:
        pending_approvals.append({
            'task_id': task_id,
            'agent_id': agent_id,
            'description': data['description'],
            'risk': data['risk']
        })
        obs.log('capability_denial', agent_id, task_id, {'reason': 'awaiting human approval'})
    else:
        obs.log('task_complete', agent_id, task_id, {'model': route.model_name, 'status': 'auto-executed'})

    return jsonify({'task_id': task_id, 'decision': decision.autonomy_level.value})

@app.route('/approve', methods=['POST'])
def approve():
    data = request.json
    task_id = data['task_id']
    approved = data['approved']
    global pending_approvals
    pending_approvals = [p for p in pending_approvals if p['task_id'] != task_id]
    event = 'task_complete' if approved else 'task_failed'
    obs.log('human_override', 'human_operator', task_id, {'approved': approved})
    obs.log(event, 'human_operator', task_id, {'status': 'approved' if approved else 'denied'})
    return jsonify({'ok': True})

@app.route('/state')
def state():
    return jsonify({
        'events': [{'event_id': e.event_id, 'event_type': e.event_type, 'agent_id': e.agent_id, 'task_id': e.task_id, 'details': e.details} for e in obs.events],
        'summary': obs.summary(),
        'savings': router.savings_report(),
        'pending': pending_approvals
    })

if __name__ == '__main__':
    app.run(debug=True, port=5050)
