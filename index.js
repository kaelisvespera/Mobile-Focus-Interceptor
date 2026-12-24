// Tavern优化工具 · akira59851 / kaelisvespera
// Public loader. Only the authenticated package contains the extension runtime.
const version = '1.4.1-tt.11';
const salt = 'fWSKiiK50q/kkUlSfi+ZYA==';
const expectedDigest = 'PXMhxnlujpZhAm3T34GYDjUpJcmcVIrNC0YruM9D2jw=';
const utf8 = new TextEncoder();
const packageUrl = new URL('./payload.json', import.meta.url);
packageUrl.searchParams.set('v', version);
const storeApi = window.__TAURITAVERN__?.api?.extension?.store;
const ttStore = typeof storeApi?.tryGetJson === 'function' && typeof storeApi.setJson === 'function' ? storeApi : null;
const entry = { namespace: 'Mobile-Focus-Interceptor', table: 'main', key: 'access' };
let runtime;
let generation = 0;
let lastWrite = Promise.resolve();

const decode = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));

async function deriveKey(password) {
    const input = utf8.encode(password);
    const base = await crypto.subtle.importKey('raw', input, 'PBKDF2', false, ['deriveKey']);
    input.fill(0);
    return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: decode(salt), iterations: 600000, hash: 'SHA-256' },
        base, { name: 'AES-GCM', length: 256 }, Boolean(ttStore), ['decrypt'],
    );
}

// Plain ST and older hosts keep a non-exportable CryptoKey on this origin only.
function deviceKey(action, key) {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open('MobileFocusInterceptor.device', 1);
        let expired = false;
        const timer = setTimeout(() => {
            expired = true;
            reject(new Error('Device storage timeout'));
        }, 2500);
        request.onupgradeneeded = () => request.result.createObjectStore('access');
        request.onerror = () => {
            clearTimeout(timer);
            reject(request.error);
        };
        request.onsuccess = () => {
            clearTimeout(timer);
            const db = request.result;
            try {
                if (expired) return;
                const tx = db.transaction('access', action === 'get' ? 'readonly' : 'readwrite');
                const store = tx.objectStore('access');
                const operation = action === 'put' ? store.put(key, 'device') : store[action]('device');
                tx.oncomplete = () => resolve(operation.result);
                tx.onabort = () => reject(tx.error);
            } catch (error) {
                reject(error);
            } finally {
                db.close();
            }
        };
    });
}

// TT syncs extensions.store separately from settings.core. This grant is sufficient
// to use the plugin. Never mirror it to browser storage, preferences or logs.
async function loadAccess() {
    if (!ttStore) return deviceKey('get');
    const { found, value } = await ttStore.tryGetJson(entry);
    if (!found || value?.v !== 1 || typeof value.grant !== 'string' ||
        !/^[A-Za-z0-9+/]{43}=$/.test(value.grant)) return null;
    const raw = decode(value.grant);
    try {
        return await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    } finally {
        raw.fill(0);
    }
}

// Queue clear after any in-flight save. A cleared record also travels through
// non-mirroring sync, where deleting a file would leave a grant on the receiver.
function saveAccess(key) {
    const write = lastWrite.then(async () => {
        if (!ttStore) return deviceKey(key ? 'put' : 'delete', key);
        const raw = key && new Uint8Array(await crypto.subtle.exportKey('raw', key));
        try {
            const grant = raw ? btoa(String.fromCharCode(...raw)) : null;
            await ttStore.setJson({ ...entry, value: { v: 1, grant } });
        } finally {
            raw?.fill(0);
        }
    });
    lastWrite = write.catch(() => {});
    return write;
}

async function readPackage() {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
        const response = await fetch(packageUrl, { cache: 'no-cache', signal: controller.signal });
        if (!response.ok) throw new Error('Package unavailable');
        const bytes = await response.arrayBuffer();
        const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
        if (btoa(String.fromCharCode(...digest)) !== expectedDigest) throw new Error('Package mismatch');
        const packet = JSON.parse(new TextDecoder().decode(bytes));
        return { iv: decode(packet.iv), data: decode(packet.data) };
    } finally {
        clearTimeout(timeout);
    }
}

async function openPackage(key, ticket, gate, report, remember = false) {
    let code;
    try {
        const packet = await readPackage();
        try {
            code = await crypto.subtle.decrypt({
                name: 'AES-GCM', iv: packet.iv,
                additionalData: utf8.encode('Mobile-Focus-Interceptor/' + version),
            }, key, packet.data);
        } catch {
            report('密码不正确，请检查后重试。', true);
            return;
        }
    } catch {
        report('无法读取当前版本的加密包。请重试，或在扩展管理中检查更新。');
        return;
    }
    if (ticket !== generation) return;
    const url = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }));
    let extension;
    try {
        extension = await import(url);
    } catch {
        report('密码已验证，但插件加载失败。请重载酒馆后重试。');
        return;
    } finally {
        URL.revokeObjectURL(url);
    }
    if (ticket !== generation) return;
    let remembered = true;
    if (remember) {
        try {
            await saveAccess(key);
        } catch {
            remembered = false;
        }
    }
    if (ticket !== generation) return;
    extension.startUnlocked(deviceStatus(remembered), gate);
    runtime = extension;
}

function deviceStatus(remembered) {
    const host = document.createElement('div');
    const root = host.attachShadow({ mode: 'open' });
    root.innerHTML = `
        <style>
            :host { display:block; text-align:start; line-height:1.65 }
            [hidden] { display:none!important }
            button { font:inherit; color:inherit; background:none; padding:.45em; cursor:pointer;
                     min-height:46px; border:0; border-radius:9px }
            button:focus-visible { outline:2px solid currentColor }
            .forget { display:block; width:100%; margin-top:1em; color:var(--mfi-danger); background:color-mix(in srgb,currentColor 8%,transparent) }
            .choices { display:flex; gap:.65em; margin-top:1em }
            .choices button { flex:1; background:color-mix(in srgb,currentColor 8%,transparent) }
            .choices .confirm { background:#a33232; color:white }
        </style>
        <div><span role="status"></span><button type="button" class="forget">清除本机记录</button></div>
        <section hidden><strong>清除解锁记录？</strong><p></p>
            <div class="choices"><button type="button" class="cancel">取消</button>
            <button type="button" class="confirm">确认清除</button></div></section>`;
    const status = root.querySelector('span');
    const button = root.querySelector('button');
    if (!remembered) {
        status.textContent = ttStore
            ? '本次已解锁。TT 未能保存解锁记录，暂时无法同步，请重开酒馆后重试。'
            : '本次已解锁。本机存储不可用，重开酒馆后需再次输入密码。';
        button.remove();
    } else {
        status.textContent = ttStore ? '已存入 TT，解锁记录随「扩展商店」同步。' : '已在本机记住';
        if (ttStore) button.textContent = '清除解锁记录';
        const prompt = root.querySelector('section');
        const confirm = root.querySelector('.confirm');
        const cancel = root.querySelector('.cancel');
        root.querySelector('p').textContent = ttStore
            ? '本次仍可使用。同步后，其他设备重载时也要重新输入密码。旧备份仍可解锁。'
            : '本次仍可使用。下次重载酒馆时需重新输入密码。';
        const ask = (open, focus = true) => {
            prompt.hidden = !open;
            button.parentElement.hidden = open;
            if (focus) (open ? cancel : button).focus({ preventScroll:true });
        };
        button.onclick = () => ask(true);
        cancel.onclick = () => ask(false);
        host.addEventListener('mfi-device-close', () => {
            if (button.isConnected && !confirm.disabled) ask(false, false);
        });
        confirm.onclick = async () => {
            if (confirm.disabled) return;
            confirm.disabled = cancel.disabled = true;
            try {
                await saveAccess();
                ask(false, false);
                status.textContent = ttStore
                    ? '已清除。重开后需输入密码。其他设备接收此次同步后也会清除，旧备份仍可解锁。'
                    : '已清除。本次仍可使用，重开酒馆后需再次输入密码。';
                button.remove();
            } catch {
                status.textContent = '清除失败，请重试。';
                confirm.disabled = cancel.disabled = false;
                ask(false);
            }
        };
    }
    return host;
}

function showGate(loadError = '', expanded = false, notice = '') {
    const gate = document.createElement('div');
    gate.id = 'mfi-unlock';
    gate.className = 'inline-drawer wide100p';
    gate.innerHTML = `
        <div class="inline-drawer-toggle inline-drawer-header">
            <b>Tavern优化工具</b>
            <div class="inline-drawer-icon fa-solid fa-circle-chevron-down down" tabindex="0" role="button"
                 aria-label="Tavern优化工具" aria-controls="mfi-unlock-content"></div>
        </div><div class="inline-drawer-content" id="mfi-unlock-content"><div></div></div>`;
    const icon = gate.querySelector('.inline-drawer-icon');
    if (expanded) {
        icon.className = 'inline-drawer-icon fa-solid fa-circle-chevron-up up';
        gate.lastElementChild.style.display = 'block';
    }
    icon.setAttribute('aria-expanded', String(!!expanded));
    icon.addEventListener('keydown', event => {
        if (event.defaultPrevented || event.isComposing || !['Enter', ' '].includes(event.key)) return;
        event.preventDefault();
        event.stopPropagation();
        if (!event.repeat) gate.firstElementChild.click();
    });
    const root = gate.lastElementChild.firstElementChild.attachShadow({ mode: 'open' });
    root.innerHTML = `
        <style>
            :host {
                display:block; color:var(--SmartThemeBodyColor, inherit); text-shadow:none;
                --paper:var(--SmartThemeBlurTintColor, Canvas);
                --ink:var(--SmartThemeBodyColor, CanvasText);
                --soft:color-mix(in srgb, currentColor 6%, transparent);
            }
            * { box-sizing:border-box }
            form { margin:0 auto; max-width:30rem; padding:18px 10px 14px; font:inherit; line-height:1.5 }
            label { display:block; font-weight:650; margin-bottom:8px }
            .field { display:flex; background:var(--soft); border:1px solid currentColor;
                     border-color:color-mix(in srgb,currentColor 48%,transparent); border-radius:12px }
            .field:focus-within { outline:2px solid var(--ink); outline-offset:2px }
            input, button { border:0; background:none; color:inherit; min-height:48px; font:inherit }
            input { min-width:0; width:100%; outline:none; padding:0 12px; font-size:max(16px,1em); border-radius:12px }
            input::placeholder { color:inherit; opacity:.65 }
            input::-ms-reveal { display:none }
            button { cursor:pointer; padding:0 14px; font-weight:600 }
            button:focus-visible { outline:2px solid currentColor; outline-offset:2px }
            button:active { opacity:.78 }
            button:disabled { cursor:wait; opacity:.65 }
            .reveal { flex:none; font-size:.91em; border-radius:10px }
            .action { display:block; width:100%; margin-top:16px; background:var(--ink);
                      color:var(--paper); color:rgb(from var(--paper) r g b); border-radius:12px }
            .action:focus-visible { outline-color:var(--ink) }
            p { margin:10px 0 0; font-size:.9em; overflow-wrap:anywhere }
            .hint { text-align:center; text-wrap:pretty; opacity:.9 }
            [role=status]:empty { display:none }
            [role=status] { font-weight:600 }
            .field:has([aria-invalid=true]) { border-color:currentColor }
        </style>
        <form novalidate>
            <label for="password">插件密码</label>
            <div class="field">
                <input id="password" type="password" autocomplete="current-password" autocapitalize="none"
                    autocorrect="off" spellcheck="false" enterkeyhint="go" required
                    placeholder="请输入密码" aria-describedby="feedback hint">
                <button type="button" class="reveal" aria-label="显示密码">显示</button>
            </div>
            <p id="feedback" role="status"></p>
            <button class="action" type="submit">解锁</button>
            <p id="hint" class="hint">首次解锁后，本机会自动登录。</p>
        </form>`;
    if (ttStore) {
        root.querySelector('#hint').replaceChildren(
            '同步「扩展商店」后，其他设备免输密码。', document.createElement('br'),
            '持有这份备份的人也能解锁。',
        );
    }
    const form = root.querySelector('form');
    const input = root.querySelector('input');
    const reveal = root.querySelector('.reveal');
    const submit = root.querySelector('.action');
    const status = root.querySelector('[role=status]');
    const report = (message, invalid = false) => {
        status.textContent = message;
        input.setAttribute('aria-invalid', String(invalid));
    };
    if (!globalThis.crypto?.subtle) {
        form.replaceChildren(status);
        report('当前页面不支持安全解锁。请使用 TT，或通过 HTTPS 或 localhost 打开酒馆。');
    } else if (loadError) {
        submit.textContent = '重试加载';
        form.replaceChildren(status, submit);
        report(loadError);
    } else if (notice) {
        report(notice);
    }
    reveal.onclick = () => {
        input.type = input.type === 'password' ? 'text' : 'password';
        reveal.textContent = input.type === 'password' ? '显示' : '隐藏';
        reveal.setAttribute('aria-label', reveal.textContent + '密码');
    };
    input.oninput = () => report('');
    form.onsubmit = async event => {
        event.preventDefault();
        if (submit.disabled || runtime) return;
        if (loadError) {
            submit.disabled = true;
            report('正在重试…');
            await start(gate);
            return;
        }
        if (!input.value) {
            report('请先输入插件密码。', true);
            input.focus();
            return;
        }
        const ticket = generation;
        submit.disabled = reveal.disabled = input.readOnly = true;
        report('正在验证…');
        try {
            const key = await deriveKey(input.value);
            await openPackage(key, ticket, gate, report, true);
            if (runtime) input.value = '';
        } catch {
            report('验证失败，请重试。');
        } finally {
            submit.disabled = reveal.disabled = input.readOnly = false;
            if (ticket !== generation) {
                input.value = '';
                report('已清除解锁记录，请重新解锁。');
            }
        }
    };
    const sync = () => {
        const open = icon.classList.contains('up');
        icon.setAttribute('aria-expanded', String(open));
        if (!open && input.type === 'text') reveal.click();
    };
    gate.addEventListener('inline-drawer-toggle', sync);
    if (!window.__TAURITAVERN_HOST__) gate.firstElementChild.addEventListener('click', () => requestAnimationFrame(sync));
    const mount = () => {
        const host = document.getElementById('extensions_settings');
        if (!host) return false;
        if (!runtime && !document.getElementById(gate.id)) host.append(gate);
        return true;
    };
    if (!mount()) {
        let tries = 0;
        const timer = setInterval(() => {
            if (mount() || ++tries >= 40) clearInterval(timer);
        }, 250);
    }
}

async function start(previousGate) {
    const ticket = generation;
    let loadError = '';
    let notice = '';
    if (globalThis.crypto?.subtle) {
        const key = await loadAccess().catch(() => {
            if (ttStore) notice = '暂时无法读取 TT 解锁记录。可重载酒馆，或输入密码解锁。';
            return null;
        });
        if (key && ticket === generation) {
            await openPackage(key, ticket, previousGate, (message, invalid) => {
                if (invalid) notice = '解锁记录已失效，请重新输入插件密码。';
                else loadError = message;
            });
            if (runtime) return;
        }
    }
    previousGate?.remove();
    showGate(loadError, !!previousGate?.querySelector('.inline-drawer-icon.up'), notice);
}

export async function cleanExtensionData() {
    generation++;
    if (runtime) {
        runtime.cleanExtensionData();
    } else {
        const context = window.SillyTavern?.getContext?.();
        if (context?.extensionSettings) {
            delete context.extensionSettings.MobileFocusInterceptor;
            context.saveSettingsDebounced?.();
        }
    }
    await saveAccess().catch(() => {
        console.warn('[Tavern优化工具] 解锁记录清除失败，请检查存储权限。');
    });
}

await start();
