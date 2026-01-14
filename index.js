const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const pm2 = require('pm2');
const { exec } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const app = express();
const PORT = 8282;
const AUTH_FILE = path.join(__dirname, 'auth.json');

app.set('trust proxy', 1); 

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, 
    max: 5, 
    message: { success: false, message: "Muitas tentativas falhas. IP bloqueado por 15 min." },
    standardHeaders: true,
    legacyHeaders: false,
});

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(session({
    secret: 'pm2-secret-key-cf-secure',
    resave: false,
    saveUninitialized: false,
    cookie: { 
        maxAge: 3600000, 
        httpOnly: true,
        secure: false 
    }
}));

function initAuth() {
    if (!fs.existsSync(AUTH_FILE)) {
        const defaultPass = '1234';
        const hash = bcrypt.hashSync(defaultPass, 10);
        const data = {
            user: 'admin',
            hash: hash,
            mustChangePassword: true
        };
        fs.writeFileSync(AUTH_FILE, JSON.stringify(data, null, 2));
    }
}
initAuth();

function getAuthData() {
    try {
        return JSON.parse(fs.readFileSync(AUTH_FILE));
    } catch (e) { return null; }
}

function updatePassword(newPass) {
    const data = getAuthData();
    data.hash = bcrypt.hashSync(newPass, 10);
    data.mustChangePassword = false;
    fs.writeFileSync(AUTH_FILE, JSON.stringify(data, null, 2));
}

function requireAuth(req, res, next) {
    if (req.session.user) {
        next();
    } else {
        res.redirect('/login');
    }
}

app.get('/login', (req, res) => {
    if (req.session.user) return res.redirect('/');
    res.send(renderLoginPage());
});

app.post('/api/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;
    const authData = getAuthData();

    if (authData && username === authData.user && bcrypt.compareSync(password, authData.hash)) {
        if (authData.mustChangePassword) {
            return res.json({ success: true, mustChange: true });
        }
        req.session.user = username;
        return res.json({ success: true, redirect: '/' });
    }
    
    res.status(401).json({ success: false, message: 'Usuário ou senha inválidos' });
});

app.post('/api/change-password', (req, res) => {
    const { username, oldPassword, newPassword } = req.body;
    const authData = getAuthData();

    if (authData && username === authData.user && bcrypt.compareSync(oldPassword, authData.hash)) {
        updatePassword(newPassword);
        req.session.user = username;
        return res.json({ success: true, redirect: '/' });
    }
    res.status(401).json({ success: false, message: 'Credenciais inválidas' });
});

app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/login');
});

app.get('/api/host', requireAuth, (req, res) => {
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    res.json({
        cpu: os.loadavg()[0].toFixed(2),
        memUsed: ((totalMem - freeMem) / 1024 / 1024 / 1024).toFixed(1),
        memTotal: (totalMem / 1024 / 1024 / 1024).toFixed(1),
        platform: os.platform() + ' ' + os.release(),
        uptime: formatUptime(Date.now() - (os.uptime() * 1000))
    });
});

app.get('/api/list', requireAuth, (req, res) => {
    pm2.connect((err) => {
        if (err) return res.status(500).json({ error: err.message });
        pm2.list((err, list) => {
            pm2.disconnect();
            if (err) return res.status(500).json({ error: err.message });
            
            const cleanList = list.map(proc => ({
                id: proc.pm_id,
                name: proc.name,
                status: proc.pm2_env.status,
                memory: (proc.monit.memory / 1024 / 1024).toFixed(1),
                cpu: proc.monit.cpu,
                uptime: formatUptime(proc.pm2_env.pm_uptime),
                restarts: proc.pm2_env.restart_time,
                version: proc.pm2_env.version || 'N/A',
                mode: proc.pm2_env.exec_mode
            }));
            res.json(cleanList);
        });
    });
});

app.get('/api/env/:id', requireAuth, (req, res) => {
    const { id } = req.params;
    pm2.connect((err) => {
        pm2.describe(id, (err, desc) => {
            pm2.disconnect();
            if (err || !desc || desc.length === 0) return res.status(500).json({});
            res.json(desc[0].pm2_env);
        });
    });
});

app.post('/api/action/:action/:id', requireAuth, (req, res) => {
    const { action, id } = req.params;
    pm2.connect((err) => {
        if (err) return res.status(500).send(err);
        
        if (action === 'flush') {
            pm2.flush(id, (err) => { 
                pm2.disconnect(); 
                if (err) return res.status(500).send(err);
                res.send({ success: true, message: "Logs limpos" }); 
            });
        } else {
            const method = ['stop', 'restart', 'reload', 'delete'].includes(action) ? action : 'restart';
            pm2[method](id, (err) => { 
                pm2.disconnect(); 
                if (err) return res.status(500).send(err);
                res.send({ success: true }); 
            });
        }
    });
});

app.get('/api/logs/:id/:type', requireAuth, (req, res) => {
    const { id, type } = req.params;
    const download = req.query.download === 'true';

    pm2.connect((err) => {
        pm2.describe(id, (err, description) => {
            pm2.disconnect();
            if (err || !description || description.length === 0) return res.status(404).send("Processo não encontrado");
            
            const filePath = type === 'err' ? description[0].pm2_env.pm_err_log_path : description[0].pm2_env.pm_out_log_path;
            const fileExists = filePath && fs.existsSync(filePath);

            if (download) {
                if (!fileExists) return res.status(404).send(`O arquivo de log não existe no disco.\nCaminho: ${filePath}`);
                
                const safeName = description[0].name.replace(/[^a-z0-9]/gi, '_').toLowerCase();
                const filename = `${safeName}-${type}-${Date.now()}.log`;
                
                return res.download(filePath, filename, (err) => {
                    if (err && !res.headersSent) res.status(500).send("Erro no download");
                });
            } else {
                if (!fileExists) return res.send('-- Log vazio ou inexistente --');
                exec(`tail -n 100 "${filePath}"`, (error, stdout) => res.send(stdout || '-- Log vazio --'));
            }
        });
    });
});

function formatUptime(timestamp) {
    if (!timestamp) return '0s';
    const diff = Date.now() - timestamp;
    const seconds = Math.floor(diff / 1000);
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    const days = Math.floor(hours / 24);
    if (days > 0) return `${days}d ${hours % 24}h`;
    if (hours > 0) return `${hours}h ${minutes % 60}m`;
    return `${minutes}m ${seconds % 60}s`;
}

app.get('/', requireAuth, (req, res) => {
    res.send(renderDashboardPage());
});

function renderLoginPage() {
    return `
    <!DOCTYPE html>
    <html lang="pt-br" class="dark">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Login PM2 HOSTS</title>
        <script src="https://cdn.tailwindcss.com"></script>
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@700&display=swap" rel="stylesheet">
        <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
        <style>
            body { 
                background: #000; 
                color: #e2e8f0; 
                font-family: 'Inter', sans-serif; 
                display: flex; 
                align-items: center; 
                justify-content: center; 
                height: 100vh;
                overflow: hidden;
            }
            .bg-glow { 
                position: absolute; width: 100%; height: 100%; 
                background: radial-gradient(circle at 50% 50%, #0f2e18 0%, #000000 80%); 
                z-index: -1; 
            }
            .login-card { 
                background: rgba(10, 10, 10, 0.6); 
                backdrop-filter: blur(20px); 
                border: 1px solid rgba(74, 222, 128, 0.2); 
                box-shadow: 0 0 40px -10px rgba(74, 222, 128, 0.15), inset 0 0 20px rgba(74, 222, 128, 0.05);
            }
            .neon-text {
                text-shadow: 0 0 10px rgba(74, 222, 128, 0.5), 0 0 20px rgba(74, 222, 128, 0.3);
            }
            .neon-input:focus {
                box-shadow: 0 0 15px rgba(74, 222, 128, 0.3);
                border-color: #4ade80;
            }
            .neon-btn {
                box-shadow: 0 0 20px rgba(74, 222, 128, 0.4);
            }
            .neon-btn:hover {
                box-shadow: 0 0 30px rgba(74, 222, 128, 0.6);
            }
        </style>
    </head>
    <body>
        <div class="bg-glow"></div>
        <div class="login-card p-10 rounded-3xl w-full max-w-sm mx-4 relative overflow-hidden">
            <div class="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-transparent via-green-500 to-transparent opacity-50"></div>
            
            <div class="text-center mb-8">
                <div class="mb-4 relative inline-block">
                    <div class="absolute inset-0 bg-green-500 blur-xl opacity-30 rounded-full"></div>
                    <i class="fa-brands fa-node-js text-6xl text-green-500 relative z-10 drop-shadow-[0_0_10px_rgba(74,222,128,0.8)]"></i>
                </div>
                <h1 class="text-3xl font-black text-white tracking-tighter mt-2">PM2 <span class="text-green-400 neon-text">HOSTS</span></h1>
                <p class="text-green-500/60 text-xs font-mono mt-1 tracking-widest uppercase">Secure Gateway</p>
            </div>

            <form id="loginForm" onsubmit="handleLogin(event)" class="space-y-5">
                <div class="relative group">
                    <i class="fa-solid fa-user absolute left-4 top-3.5 text-green-500/50 group-focus-within:text-green-400 transition"></i>
                    <input type="text" id="username" class="neon-input w-full bg-black/40 border border-green-500/30 rounded-xl pl-10 pr-4 py-3 text-white focus:outline-none transition placeholder-green-500/20" placeholder="USERNAME">
                </div>
                <div class="relative group">
                    <i class="fa-solid fa-lock absolute left-4 top-3.5 text-green-500/50 group-focus-within:text-green-400 transition"></i>
                    <input type="password" id="password" class="neon-input w-full bg-black/40 border border-green-500/30 rounded-xl pl-10 pr-4 py-3 text-white focus:outline-none transition placeholder-green-500/20" placeholder="PASSWORD">
                </div>
                
                <div id="errorMsg" class="text-red-400 text-xs text-center hidden font-bold bg-red-900/20 py-2 rounded border border-red-500/20"></div>
                
                <button type="submit" class="neon-btn w-full bg-green-600 hover:bg-green-500 text-black font-black py-3.5 rounded-xl transition transform hover:scale-[1.02] tracking-wide">ACCESS SYSTEM</button>
            </form>

            <form id="changePassForm" onsubmit="handleChangePass(event)" class="space-y-5 hidden">
                <div class="bg-yellow-500/10 border border-yellow-500/30 p-4 rounded-xl text-yellow-200 text-xs mb-4 flex items-center gap-3">
                    <i class="fa-solid fa-shield-halved text-xl"></i>
                    <span>Security Alert: Password change required for first access.</span>
                </div>
                <div class="relative">
                    <input type="password" id="newPassword" class="neon-input w-full bg-black/40 border border-green-500/30 rounded-xl p-3 text-white focus:outline-none transition text-center" placeholder="NEW STRONG PASSWORD" required>
                </div>
                <div id="changeErrorMsg" class="text-red-400 text-xs text-center hidden"></div>
                <button type="submit" class="neon-btn w-full bg-blue-600 hover:bg-blue-500 text-white font-bold py-3.5 rounded-xl transition">UPDATE CREDENTIALS</button>
            </form>
        </div>
        <script>
            let cUser='', cPass='';
            async function handleLogin(e){ e.preventDefault(); const u=document.getElementById('username').value, p=document.getElementById('password').value, err=document.getElementById('errorMsg'); 
                try{ const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})}); const d=await r.json();
                if(d.success){ if(d.mustChange){ cUser=u; cPass=p; document.getElementById('loginForm').classList.add('hidden'); document.getElementById('changePassForm').classList.remove('hidden'); } else { window.location.href=d.redirect; } } else { err.innerText=d.message; err.classList.remove('hidden'); } } catch(e){ err.innerText="Erro de conexão"; err.classList.remove('hidden'); } }
            async function handleChangePass(e){ e.preventDefault(); const np=document.getElementById('newPassword').value, err=document.getElementById('changeErrorMsg');
                if(np.length<4){ err.innerText="Senha muito curta."; err.classList.remove('hidden'); return; }
                const r=await fetch('/api/change-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:cUser,oldPassword:cPass,newPassword:np})}); const d=await r.json();
                if(d.success){ window.location.href=d.redirect; } else { err.innerText=d.message; err.classList.remove('hidden'); } }
        </script>
    </body>
    </html>`;
}

function renderDashboardPage() {
    return `
    <!DOCTYPE html>
    <html lang="pt-br" class="dark">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>PM2 HOSTS</title>
        <script src="https://cdn.tailwindcss.com"></script>
        <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
        <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
        <script>
            tailwind.config = { darkMode: 'class', theme: { extend: { fontFamily: { sans: ['Inter', 'sans-serif'], mono: ['JetBrains Mono', 'monospace'] }, colors: { slate: { 850: '#1e293b', 900: '#0f172a' } } } } }
        </script>
        <style>
            body { background-color: #0b1120; background-image: radial-gradient(circle at 50% 50%, #172033 0%, #0b1120 100%); color: #e2e8f0; min-height: 100vh; }
            .status-dot { height: 8px; width: 8px; border-radius: 50%; display: inline-block; margin-right: 6px; box-shadow: 0 0 8px currentColor; }
            .scroll-logs::-webkit-scrollbar { width: 8px; }
            .scroll-logs::-webkit-scrollbar-track { background: #0f172a; }
            .scroll-logs::-webkit-scrollbar-thumb { background: #334155; border-radius: 4px; border: 2px solid #0f172a; }
            [data-tooltip]:hover::after { content: attr(data-tooltip); position: absolute; bottom: 115%; left: 50%; transform: translateX(-50%); background: #1e293b; border: 1px solid #334155; color: #fff; padding: 4px 8px; border-radius: 4px; font-size: 10px; white-space: nowrap; z-index: 50; pointer-events: none; }
            [data-tooltip] { position: relative; }
        </style>
    </head>
    <body class="p-4 md:p-8 font-sans">
        
        <header class="max-w-7xl mx-auto mb-8 flex flex-col md:flex-row justify-between items-center gap-4 p-4 rounded-xl bg-slate-800/50 border border-slate-700 backdrop-blur-md shadow-xl sticky top-2 z-40">
            <div class="flex items-center gap-3">
                <div class="bg-green-600/20 p-2 rounded-lg border border-green-500/30">
                    <i class="fa-brands fa-node-js text-2xl text-green-400"></i>
                </div>
                <div>
                    <h1 class="text-lg font-bold text-white tracking-tight">PM2 <span class="text-green-400">HOSTS</span></h1>
                    <div class="flex items-center gap-2 text-[10px] font-mono text-gray-400">
                        <span class="w-1.5 h-1.5 rounded-full bg-green-500 animate-pulse"></span>
                        <span id="host-platform">ONLINE</span>
                    </div>
                </div>
            </div>
            <div class="flex-1 w-full md:max-w-md relative">
                <i class="fa-solid fa-search absolute left-3 top-3 text-gray-500"></i>
                <input type="text" id="search" onkeyup="filterGrid()" placeholder="Filtrar processos..." class="w-full bg-slate-900/80 border border-slate-700 text-gray-200 text-sm rounded-lg pl-10 pr-4 py-2 focus:outline-none focus:border-green-500 transition">
            </div>
            <div class="flex gap-4 items-center hidden md:flex text-xs font-mono text-gray-400">
                <div class="text-right"><div>CPU</div><div id="host-load" class="text-white font-bold">...</div></div>
                <div class="h-6 w-px bg-slate-700"></div>
                <div class="text-right"><div>RAM</div><div id="host-ram" class="text-blue-400 font-bold">...</div></div>
                <button onclick="loadData()" class="ml-2 bg-slate-700 hover:bg-slate-600 text-white p-2 rounded transition shadow-lg"><i class="fa-solid fa-rotate"></i></button>
                <a href="/logout" class="ml-2 bg-red-900/20 hover:bg-red-900/40 text-red-400 border border-red-900/50 p-2 rounded transition shadow-lg" title="Sair"><i class="fa-solid fa-sign-out-alt"></i></a>
            </div>
        </header>

        <main id="process-grid" class="max-w-7xl mx-auto grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 pb-20"></main>

        <div id="log-modal" class="fixed inset-0 z-50 hidden flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 transition-opacity duration-300">
            <div class="bg-[#0d1117] w-full max-w-5xl h-[85vh] rounded-xl border border-slate-700 shadow-2xl flex flex-col overflow-hidden transform scale-100">
                <div class="bg-[#161b22] px-4 py-3 flex justify-between items-center border-b border-slate-700 select-none">
                    <div class="flex items-center gap-2">
                        <button onclick="closeModal('log-modal')" class="w-3 h-3 rounded-full bg-[#ff5f56] hover:brightness-75 transition shadow-sm" title="Fechar"></button>
                        <div class="w-3 h-3 rounded-full bg-[#ffbd2e] shadow-sm"></div>
                        <div class="w-3 h-3 rounded-full bg-[#27c93f] shadow-sm"></div>
                        <span class="ml-4 font-mono text-xs text-gray-400 flex items-center gap-2" id="modal-title"><i class="fa-solid fa-terminal"></i> terminal</span>
                    </div>
                    <div class="flex items-center gap-1 bg-slate-800/50 rounded-lg p-1 border border-slate-700/50">
                         <button onclick="downloadLog()" class="text-gray-400 hover:text-white hover:bg-slate-700 px-3 py-1 rounded transition text-xs font-mono flex items-center gap-2"><i class="fa-solid fa-download"></i> Baixar</button>
                         <div class="w-px h-4 bg-slate-700"></div>
                         <button onclick="flushLogs()" class="text-gray-400 hover:text-yellow-400 hover:bg-slate-700 px-3 py-1 rounded transition text-xs font-mono flex items-center gap-2"><i class="fa-solid fa-eraser"></i> Limpar</button>
                         <div class="w-px h-4 bg-slate-700"></div>
                         <button onclick="closeModal('log-modal')" class="text-gray-400 hover:text-red-400 hover:bg-slate-700 px-3 py-1 rounded transition text-xs font-mono flex items-center gap-2"><i class="fa-solid fa-xmark"></i> Fechar</button>
                    </div>
                </div>
                <div class="flex border-b border-slate-800 bg-[#0d1117]">
                    <button onclick="switchLogType('out')" id="btn-log-out" class="w-1/2 py-2 text-xs font-mono border-b-2 border-green-500 text-green-400 bg-green-500/5 transition">OUTPUT (STDOUT)</button>
                    <button onclick="switchLogType('err')" id="btn-log-err" class="w-1/2 py-2 text-xs font-mono border-b-2 border-transparent text-gray-500 hover:text-red-400 transition">ERRORS (STDERR)</button>
                </div>
                <pre id="log-content" class="flex-1 p-4 overflow-auto font-mono text-xs text-gray-300 scroll-logs whitespace-pre-wrap leading-relaxed bg-[#0d1117]"></pre>
            </div>
        </div>

        <div id="env-modal" class="fixed inset-0 z-50 hidden flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
            <div class="bg-slate-900 w-full max-w-2xl max-h-[80vh] rounded-xl border border-slate-700 shadow-2xl flex flex-col overflow-hidden">
                <div class="bg-slate-800 px-4 py-3 flex justify-between items-center border-b border-slate-700">
                    <div class="flex items-center gap-2">
                        <button onclick="closeModal('env-modal')" class="w-3 h-3 rounded-full bg-[#ff5f56] hover:brightness-75"></button>
                        <div class="w-3 h-3 rounded-full bg-[#ffbd2e]"></div>
                        <div class="w-3 h-3 rounded-full bg-[#27c93f]"></div>
                        <h3 class="text-purple-400 font-bold text-xs ml-3 tracking-widest">ENV VARS</h3>
                    </div>
                    <button onclick="closeModal('env-modal')" class="text-gray-400 hover:text-white"><i class="fa-solid fa-xmark"></i></button>
                </div>
                <div id="env-content" class="flex-1 p-6 overflow-auto font-mono text-xs space-y-1 scroll-logs bg-[#0f172a]"></div>
            </div>
        </div>

        <script>
            let currentLogId = null;
            let currentLogType = 'out';
            let updateInterval;

            async function loadData() {
                try {
                    const [hostRes, procRes] = await Promise.all([fetch('/api/host'), fetch('/api/list')]);
                    const host = await hostRes.json();
                    const procs = await procRes.json();
                    document.getElementById('host-platform').innerText = host.platform;
                    document.getElementById('host-load').innerText = host.cpu + '%';
                    document.getElementById('host-ram').innerHTML = host.memUsed + '<span class="text-xs text-gray-500">GB</span>';
                    renderGrid(procs);
                } catch(e) { 
                    if(e.status === 401 || e.status === 403) window.location.href = '/login';
                }
            }

            function renderGrid(procs) {
                const term = document.getElementById('search').value.toLowerCase();
                const grid = document.getElementById('process-grid');
                grid.innerHTML = '';
                const filtered = procs.filter(p => p.name.toLowerCase().includes(term) || p.id.toString().includes(term));
                filtered.forEach(p => {
                    const isOnline = p.status === 'online';
                    const statusColor = isOnline ? 'text-green-400' : 'text-red-400';
                    const bgStatus = isOnline ? 'bg-green-500' : 'bg-red-500';
                    const borderClass = isOnline ? 'border-slate-700 hover:border-green-500/30' : 'border-red-900/40 hover:border-red-500/50';
                    grid.innerHTML += \`
                    <div class="bg-slate-800/40 rounded-xl border \${borderClass} p-5 relative group transition-all duration-300 hover:-translate-y-1 shadow-lg hover:shadow-2xl z-0 hover:z-10 backdrop-blur-sm">
                        <div class="flex justify-between items-start mb-4">
                            <div>
                                <h2 class="text-lg font-bold text-white tracking-tight">\${p.name}</h2>
                                <div class="flex items-center gap-2 mt-1">
                                    <span class="status-dot \${bgStatus} animate-pulse"></span>
                                    <span class="text-[10px] font-mono font-bold uppercase tracking-wider \${statusColor}">\${p.status}</span>
                                    <span class="text-[10px] text-slate-500 font-mono ml-1 border border-slate-700 px-1.5 rounded">ID \${p.id}</span>
                                </div>
                            </div>
                            <div class="text-right"><div class="text-[10px] text-gray-400 font-mono font-bold uppercase">UPTIME</div><div class="text-xs font-mono text-blue-300">\${p.uptime}</div></div>
                        </div>
                        <div class="flex justify-between items-center mb-5 bg-slate-900/50 p-2 rounded border border-slate-700/50 text-xs font-mono text-gray-400">
                             <div>CPU: <span class="text-white">\${p.cpu}%</span></div><div class="h-3 w-px bg-slate-700"></div><div>MEM: <span class="text-white">\${p.memory}MB</span></div><div class="h-3 w-px bg-slate-700"></div><div>RES: <span class="text-white">\${p.restarts}</span></div>
                        </div>
                        <div class="grid grid-cols-4 gap-2">
                            <button onclick="openLogs(\${p.id}, '\${p.name}')" class="col-span-2 bg-slate-700 hover:bg-slate-600 text-gray-200 py-2 rounded text-xs font-medium transition flex items-center justify-center gap-2 border border-slate-600 shadow-sm" data-tooltip="Abrir Terminal"><i class="fa-solid fa-terminal text-green-400"></i> LOGS</button>
                            <button onclick="openEnv(\${p.id})" class="col-span-2 bg-slate-700 hover:bg-slate-600 text-gray-200 py-2 rounded text-xs font-medium transition flex items-center justify-center gap-2 border border-slate-600 shadow-sm" data-tooltip="Variáveis de Ambiente"><i class="fa-solid fa-microchip text-purple-400"></i> ENV</button>
                            <button onclick="action('restart', \${p.id})" class="col-span-2 bg-blue-600/10 hover:bg-blue-600/20 text-blue-400 border border-blue-500/30 py-2 rounded text-xs font-bold transition flex items-center justify-center gap-2" data-tooltip="Hard Restart"><i class="fa-solid fa-power-off"></i> RESTART</button>
                            <button onclick="action('reload', \${p.id})" class="col-span-1 bg-purple-600/10 hover:bg-purple-600/20 text-purple-400 border border-purple-500/30 py-2 rounded text-xs font-bold transition flex items-center justify-center" data-tooltip="Zero-Downtime Reload"><i class="fa-solid fa-rotate"></i></button>
                            <button onclick="action('stop', \${p.id})" class="col-span-1 bg-red-600/10 hover:bg-red-600/20 text-red-400 border border-red-500/30 py-2 rounded text-xs font-bold transition flex items-center justify-center" data-tooltip="Parar Serviço"><i class="fa-solid fa-stop"></i></button>
                        </div>
                    </div>\`;
                });
            }
            function filterGrid() { loadData(); }
            async function action(type, id) { if(type === 'stop' && !confirm('Confirmar parada?')) return; await fetch(\`/api/action/\${type}/\${id}\`, { method: 'POST' }); setTimeout(loadData, 500); }
            async function flushLogs() { if(!currentLogId || !confirm('Limpar log?')) return; const btn = document.querySelector('.fa-eraser').parentElement; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ...'; try{ await fetch(\`/api/action/flush/\${currentLogId}\`, { method: 'POST' }); fetchLogs(); } finally { btn.innerHTML = '<i class="fa-solid fa-eraser"></i> Limpar'; } }
            async function openEnv(id) {
                const res = await fetch(\`/api/env/\${id}\`); const env = await res.json();
                const el = document.getElementById('env-content'); el.innerHTML = '';
                Object.keys(env).forEach(key => { if(key.startsWith('pm2_') || key.startsWith('PM2_')) return;
                    el.innerHTML += \`<div class="flex border-b border-slate-800 py-2 hover:bg-slate-900 px-2 transition rounded group"><span class="w-1/3 text-purple-400 truncate text-right pr-4 select-all group-hover:text-purple-300 font-mono">\${key}</span><span class="w-2/3 text-gray-300 break-all select-all font-mono">\${env[key]}</span></div>\`; });
                document.getElementById('env-modal').classList.remove('hidden'); document.getElementById('env-modal').classList.add('flex');
            }
            function openLogs(id, name) {
                currentLogId = id; document.getElementById('modal-title').innerHTML = \`<i class="fa-solid fa-terminal"></i> root@pm2:~\${name.toLowerCase()}#\`;
                const modal = document.getElementById('log-modal'); modal.classList.remove('hidden'); modal.classList.add('flex');
                fetchLogs(); if(updateInterval) clearInterval(updateInterval); updateInterval = setInterval(fetchLogs, 3000);
            }
            async function fetchLogs() { if(!currentLogId) return; try { const res = await fetch(\`/api/logs/\${currentLogId}/\${currentLogType}\`); if(res.status === 404) { document.getElementById('log-content').innerText = 'Log não encontrado.'; return; } const text = await res.text(); const el = document.getElementById('log-content'); if(el.innerText.length !== text.length) { el.innerText = text; el.scrollTop = el.scrollHeight; } } catch(e) {} }
            function switchLogType(type) { currentLogType = type; const bOut = document.getElementById('btn-log-out'), bErr = document.getElementById('btn-log-err'); bOut.className = "w-1/2 py-2 text-xs font-mono border-b-2 transition " + (type==='out'?"border-green-500 text-green-400 bg-green-500/5":"border-transparent text-gray-500 hover:text-green-400 transition"); bErr.className = "w-1/2 py-2 text-xs font-mono border-b-2 transition " + (type==='err'?"border-red-500 text-red-400 bg-red-500/5":"border-transparent text-gray-500 hover:text-red-400 transition"); fetchLogs(); }
            function downloadLog() { window.location.href = \`/api/logs/\${currentLogId}/\${currentLogType}?download=true\`; }
            function closeModal(id) { document.getElementById(id).classList.add('hidden'); document.getElementById(id).classList.remove('flex'); if(id === 'log-modal' && updateInterval) clearInterval(updateInterval); }
            loadData(); setInterval(loadData, 5000);
        </script>
    </body>
    </html>`;
}

app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 PM2 HOSTS rodando em http://0.0.0.0:${PORT}`);
    console.log(`🔑 Login Inicial: admin / 1234`);
});