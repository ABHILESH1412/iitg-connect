# 🌐 iitg-connect

Stay logged in to the IIT Guwahati internet without keeping a browser tab open. Works on 🐧 Linux, 🍎 macOS and 🪟 Windows, even with Cloudflare WARP on.

## 📥 Install

Nothing else is needed: no Rust, no libraries. Just be online while installing (log in through the browser one last time 😉).

🐧 **Linux** / 🍎 **macOS**: paste this in a terminal

```bash
curl -fsSL https://raw.githubusercontent.com/ABHILESH1412/iitg-connect/main/install.sh | sh
```

🪟 **Windows**: paste this in PowerShell

```powershell
irm https://raw.githubusercontent.com/ABHILESH1412/iitg-connect/main/install.ps1 | iex
```

✅ Done! Open a new terminal and the commands below are ready to use.

## 🚀 Usage

| Command | What it does |
|---|---|
| `iitg-connect` | 🔌 Log in and stay logged in, quietly in the background |
| `iitg-stop` | 🛑 Stop it and log out |
| `iitg-update` | 🔑 Change your saved username/password |
| `iitg-status` | 📊 Check whether it's running |

### 🔐 First run

```bash
iitg-connect
```

It asks for your IITG username and password **once** and saves them securely in your system's password store (🐧 GNOME Keyring / KWallet, 🍎 Keychain, 🪟 Credential Manager); on a Linux system without one, in a file only you can read. After that, just type `iitg-connect` and you're online. You can close the terminal; it keeps running. 🎉

### 🔁 Changed your password?

```bash
iitg-update
```

### ⏱️ Refresh interval (optional)

It refreshes your session every 10 minutes. To change that:

```bash
IITG_INTERVAL=15 iitg-connect           # 🐧 🍎
```

```powershell
$env:IITG_INTERVAL=15; iitg-connect     # 🪟
```

## 🔄 Updating

Run the install command again. If iitg-connect is running, it restarts by itself.

## 🩺 Troubleshooting

Not connecting? Run `iitg-status`: it shows the last thing that happened and where the log file is. The log records every failed login or refresh with the reason.
