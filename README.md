# PM2 HOSTS - Secure Process Manager

![License](https://img.shields.io/badge/license-MIT-green)
![Node](https://img.shields.io/badge/node-%3E%3D14.0.0-blue)
![Status](https://img.shields.io/badge/status-stable-success)

**PM2 HOSTS** é uma interface web moderna, segura e leve para gerenciar seus processos PM2. Desenvolvido com foco em segurança e usabilidade, possui um visual Neon/Cyberpunk e funcionalidades de sysadmin integradas.

---

## 🚀 Funcionalidades

- **🔒 Login Seguro:** Autenticação com Bcrypt, proteção contra Brute-force e gerenciamento de sessão.
- **🎨 UI Moderna:** Interface Neon Dark Mode responsiva e intuitiva.
- **⚡ Gestão Completa:** Restart, Stop, Reload (Zero-downtime) e Delete processos.
- **📄 Logs em Tempo Real:** Visualizador de logs estilo terminal com suporte a download e limpeza (flush).
- **🛠️ Variáveis de Ambiente:** Visualize as ENV vars dos seus processos de forma segura.
- **📊 Monitoramento de Host:** Uso de CPU e Memória do servidor em tempo real.

---

## 📦 Instalação

1. Clone o repositório:
   ```bash
   git clone [https://github.com/SEU_USUARIO/pm2-hosts.git](https://github.com/SEU_USUARIO/pm2-hosts.git)
   cd pm2-hosts
Instale as dependências:

Bash

npm install
Inicie o painel:

Bash

# Rodando direto com Node
npm start

# OU rodando via PM2 (Recomendado)
pm2 start index.js --name "pm2-hosts"
Acesse no navegador:

http://seu-ip:8282
🔑 Primeiro Acesso
Por padrão, o sistema cria uma credencial inicial segura.

Usuário: admin

Senha: 1234

⚠️ Importante: No primeiro login, você será obrigado a redefinir a senha para uma de sua escolha.

🛡️ Segurança
Este projeto foi desenhado para ser seguro, mas recomenda-se fortemente o uso de um Proxy Reverso (Nginx/Apache) com SSL (HTTPS) em produção.

Exemplo de config Nginx:

Nginx

server {
    server_name painel.seusite.com;
    location / {
        proxy_pass http://localhost:8282;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
    }
}
🛠️ Tecnologias
Node.js

Express

PM2 API

TailwindCSS (CDN)

Bcrypt.js

Desenvolvido por Kawan Costa.