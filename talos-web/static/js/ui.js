import { API } from './api.js';
import { t } from './i18n.js';

export const UI = {
    elements: {},

    init() {
        this.elements = {
            treeContainer: $('#tree-container'), // Use jQuery selector for jstree
            header: document.getElementById('viewer-header'),
            treeSearch: document.getElementById('tree-search'),
            clearSearch: document.getElementById('clear-search'),
            viewer: document.getElementById('viewer-content'),
            modal: document.getElementById('modal'),
            form: document.getElementById('encrypt-form'),
            statusStorage: document.getElementById('status-storage'),
            statusBunker: document.getElementById('status-bunker'),
            // Auth Indicator
            authIndicator: document.getElementById('auth-indicator'),
            authIcon: document.getElementById('auth-icon'),
            authText: document.getElementById('auth-text'),
            entryPath: document.getElementById('entry-path'),
            entryOriginalPath: document.getElementById('entry-original-path'),
            entryUser: document.getElementById('entry-user'),
            entrySecret: document.getElementById('entry-secret'),
            entryUrl: document.getElementById('entry-url'),
            entryDesc: document.getElementById('entry-desc'),
            btnEntryGen: document.getElementById('btn-entry-gen'),
            btnClearSecret: document.getElementById('btn-clear-secret'),
            btnExecuteSecret: document.getElementById('btn-execute-secret'),
            entryGenLength: document.getElementById('entry-gen-length'),
            entryGenLenVal: document.getElementById('entry-gen-len-val'),
            entryGenUpper: document.getElementById('entry-gen-upper'),
            entryGenNums: document.getElementById('entry-gen-nums'),
            entryGenSyms: document.getElementById('entry-gen-syms'),
            systemFreeze: document.getElementById('system-freeze'),
            btnReconnect: document.getElementById('btn-reconnect'),
            // Setup Elements
            setupModal: document.getElementById('setup-modal'),
            setupForm: document.getElementById('setup-form'),
            setupKey: document.getElementById('setup-key'),
            btnSetupGen: document.getElementById('btn-setup-gen'),
            setupGenLength: document.getElementById('setup-gen-length'),
            setupGenLenVal: document.getElementById('setup-gen-len-val'),
            setupGenUpper: document.getElementById('setup-gen-upper'),
            setupGenNums: document.getElementById('setup-gen-nums'),
            setupGenSyms: document.getElementById('setup-gen-syms'),
            importForm: document.getElementById('import-form'),
            importKey: document.getElementById('import-key'),
            importPassphrase: document.getElementById('import-passphrase'),
            tabGenerate: document.getElementById('tab-generate'),
            tabImport: document.getElementById('tab-import'),
            // Audit Elements
            auditModal: document.getElementById('audit-modal'),
            auditTableBody: document.getElementById('audit-table-body'),
            btnCloseAudit: document.getElementById('btn-close-audit'),
            // Login Elements
            loginModal: document.getElementById('login-modal'),
            loginForm: document.getElementById('login-form'),
            loginKey: document.getElementById('login-key'),
            notificationArea: document.getElementById('notification-area'),
            // App dialog
            dialogModal: document.getElementById('dialog-modal'),
            dialogTitle: document.getElementById('dialog-title'),
            dialogMessage: document.getElementById('dialog-message'),
            dialogInput: document.getElementById('dialog-input'),
            dialogConfirm: document.getElementById('dialog-confirm'),
            dialogCancel: document.getElementById('dialog-cancel'),
        };

        if (this.elements.btnClearSecret) {
            this.elements.btnClearSecret.onclick = () => this.clearSecretField();
        }
        if (this.elements.entrySecret) {
            this.elements.entrySecret.addEventListener('input', () => {
                // Typing a new password must leave KEEP mode; otherwise a later
                // clear-to-empty save would re-write a previously corrupted secret.
                this.elements.entrySecret.dataset.keepSecret = '';
                if (this.elements.entrySecret.dataset.clearSecret === '1') {
                    this.elements.entrySecret.dataset.clearSecret = '';
                }
                if (this.elements.entrySecret.placeholder === t('ph_secret_unchanged')
                    || this.elements.entrySecret.placeholder === t('ph_secret_cleared')) {
                    this.elements.entrySecret.placeholder = t('ph_secret');
                }
            });
        }
    },

    openModal({ focusPath = false } = {}) {
        // Defense: a prior successful save used to leave the submit button stuck
        // on disabled/"Saving…" because edit paths do not call clearForm().
        if (this.elements.btnExecuteSecret) {
            this.elements.btnExecuteSecret.disabled = false;
            this.elements.btnExecuteSecret.innerText = t('btn_execute');
        }
        this.elements.modal.classList.remove('hidden');
        if (focusPath && this.elements.entryPath) {
            requestAnimationFrame(() => {
                const el = this.elements.entryPath;
                el.focus();
                const len = el.value.length;
                try { el.setSelectionRange(len, len); } catch (_) { /* ignore */ }
            });
        }
    },
    closeModal() { this.elements.modal.classList.add('hidden'); },

    openSetupModal() { this.elements.setupModal.classList.remove('hidden'); },
    closeSetupModal() { this.elements.setupModal.classList.add('hidden'); },

    openAuditModal() { this.elements.auditModal.classList.remove('hidden'); },
    closeAuditModal() { this.elements.auditModal.classList.add('hidden'); },

    openLoginModal() { this.elements.loginModal.classList.remove('hidden'); },
    closeLoginModal() { this.elements.loginModal.classList.add('hidden'); },

    /**
     * Native-styled confirm. Resolves true/false.
     */
    confirm(message, { title = '' } = {}) {
        return this._openDialog({ mode: 'confirm', title, message });
    },

    /**
     * Native-styled prompt. Resolves string or null if cancelled.
     */
    prompt(message, { title = '', defaultValue = '', placeholder = '' } = {}) {
        return this._openDialog({ mode: 'prompt', title, message, defaultValue, placeholder });
    },

    _openDialog({ mode, title, message, defaultValue = '', placeholder = '' }) {
        return new Promise((resolve) => {
            const modal = this.elements.dialogModal;
            const input = this.elements.dialogInput;
            const confirmBtn = this.elements.dialogConfirm;
            const cancelBtn = this.elements.dialogCancel;

            this.elements.dialogTitle.innerText = title || (mode === 'prompt' ? t('btn_confirm') : t('btn_confirm'));
            this.elements.dialogMessage.innerText = message || '';

            if (mode === 'prompt') {
                input.classList.remove('hidden');
                input.value = defaultValue;
                input.placeholder = placeholder;
            } else {
                input.classList.add('hidden');
                input.value = '';
            }

            modal.classList.remove('hidden');

            const cleanup = (result) => {
                modal.classList.add('hidden');
                confirmBtn.onclick = null;
                cancelBtn.onclick = null;
                input.onkeydown = null;
                document.removeEventListener('keydown', onEsc);
                resolve(result);
            };

            const onEsc = (e) => {
                if (e.key === 'Escape') cleanup(mode === 'prompt' ? null : false);
            };
            document.addEventListener('keydown', onEsc);

            confirmBtn.onclick = () => {
                if (mode === 'prompt') cleanup(input.value.trim() || null);
                else cleanup(true);
            };
            cancelBtn.onclick = () => cleanup(mode === 'prompt' ? null : false);

            if (mode === 'prompt') {
                input.onkeydown = (e) => {
                    if (e.key === 'Enter') {
                        e.preventDefault();
                        confirmBtn.click();
                    }
                };
                requestAnimationFrame(() => {
                    input.focus();
                    input.select();
                });
            } else {
                requestAnimationFrame(() => confirmBtn.focus());
            }
        });
    },
    showNotification(message, type = 'info') {
        const notif = document.createElement('div');
        let colors = 'border-zinc-500 text-zinc-300 shadow-[0_0_10px_rgba(113,113,122,0.3)]';
        if (type === 'success') colors = 'border-green-500 text-green-500 shadow-[0_0_10px_rgba(34,197,94,0.3)]';
        if (type === 'error') colors = 'border-red-500 text-red-500 shadow-[0_0_10px_rgba(239,68,68,0.3)]';

        notif.className = `bg-black border p-4 text-xs font-mono uppercase tracking-wider transition-all duration-500 transform translate-x-full opacity-0 ${colors} pointer-events-auto`;
        notif.innerText = message;

        this.elements.notificationArea.appendChild(notif);

        // Animate in
        requestAnimationFrame(() => {
            notif.classList.remove('translate-x-full', 'opacity-0');
        });

        // Remove after 3s
        setTimeout(() => {
            notif.classList.add('translate-x-full', 'opacity-0');
            setTimeout(() => notif.remove(), 500);
        }, 3000);
    },

    updateHealth(status) {
        const updateIndicator = (el, ok) => {
            el.className = `w-3 h-3 rounded-full transition-all duration-500 ${ok ? 'bg-green-500 shadow-[0_0_15px_#22c55e]' : 'bg-red-500 shadow-[0_0_15px_#ef4444]'}`;
        };
        updateIndicator(this.elements.statusStorage, status.storage);
        updateIndicator(this.elements.statusBunker, status.bunker);
    },

    setAuthMethod(method) {
        this.elements.authIndicator.classList.remove('hidden');
        this.elements.authText.dataset.method = method || '';
        if (method === 'mtls') {
            this.elements.authIcon.setAttribute('data-lucide', 'award');
            this.elements.authIcon.classList.replace('text-zinc-500', 'text-yellow-500');
            this.elements.authText.innerText = t('auth_diplomatic');
            this.elements.authText.classList.replace('text-zinc-500', 'text-yellow-500');
        } else if (method === 'oidc' || method === 'oidc+vault' || method === 'oidc+device') {
            this.elements.authIcon.setAttribute('data-lucide', 'shield');
            this.elements.authIcon.classList.replace('text-yellow-500', 'text-green-500');
            this.elements.authText.innerText = t('auth_oidc');
            this.elements.authText.classList.replace('text-yellow-500', 'text-green-500');
        } else {
            this.elements.authIcon.setAttribute('data-lucide', 'key');
            this.elements.authIcon.classList.replace('text-green-500', 'text-zinc-500');
            this.elements.authText.innerText = t('auth_master_key');
            this.elements.authText.classList.replace('text-green-500', 'text-zinc-500');
        }
        // @ts-ignore
        lucide.createIcons();
    },

    setFreezeState(frozen) {
        if (frozen) {
            this.elements.systemFreeze.classList.remove('hidden');
        } else {
            this.elements.systemFreeze.classList.add('hidden');
        }
    },

    transformDataForJsTree(nodes) {
        return nodes.map(node => ({
            text: node.name,
            icon: node.is_dir ? 'jstree-folder' : 'jstree-file',
            children: node.children ? this.transformDataForJsTree(node.children) : [],
            data: {
                path: node.path,
                is_dir: node.is_dir
            }
        }));
    },

    renderTree(nodes, contextMenuItems) {
        const treeData = this.transformDataForJsTree(nodes);
        
        const instance = this.elements.treeContainer.jstree(true);
        if (instance) {
            // If tree exists, update data and refresh
            instance.settings.core.data = treeData;
            instance.refresh();
        } else {
            // If tree doesn't exist, create it for the first time
            this.elements.treeContainer.jstree({
                'core': {
                    'data': treeData,
                    'check_callback': true,
                    'themes': { 'name': 'default-dark', 'responsive': true }
                },
                'plugins': ['contextmenu', 'search'],
                'contextmenu': { 'items': contextMenuItems },
                'search': {
                    'case_insensitive': true,
                    'show_only_matches': true,
                    'show_only_matches_children': true,
                }
            });
        }
    },
    
    setDecryptingStatus(path) {
        this.elements.header.innerText = t('status_decrypting', { path });
    },
    
    parseContentToForm(text) {
        const lines = text.split('\n');
        // If secret is hidden, show empty or placeholder, but DO NOT fill the value with the marker
        if (lines[0] === '__TALOS_HIDDEN_SECRET__') {
            this.elements.entrySecret.value = '';
            this.elements.entrySecret.placeholder = t('ph_secret_unchanged');
            this.elements.entrySecret.dataset.keepSecret = '1';
            this.elements.entrySecret.dataset.clearSecret = '';
            if (this.elements.btnClearSecret) this.elements.btnClearSecret.classList.remove('hidden');
        } else {
            this.elements.entrySecret.value = lines[0] || '';
            this.elements.entrySecret.dataset.keepSecret = '';
            this.elements.entrySecret.dataset.clearSecret = '';
            if (this.elements.btnClearSecret) this.elements.btnClearSecret.classList.add('hidden');
        }
        
        // Reset other fields
        this.elements.entryUser.value = '';
        this.elements.entryUrl.value = '';
        this.elements.entryDesc.value = '';

        let descAccumulator = [];
        
        for (let i = 1; i < lines.length; i++) {
            const line = lines[i];
            if (line.startsWith('User: ')) this.elements.entryUser.value = line.substring(6);
            else if (line.startsWith('URL: ')) this.elements.entryUrl.value = line.substring(5);
            else descAccumulator.push(line);
        }
        this.elements.entryDesc.value = descAccumulator.join('\n').trim();
        // @ts-ignore
        lucide.createIcons();
    },

    async clearSecretField() {
        const ok = await this.confirm(t('confirm_clear_secret'), { title: t('btn_clear_secret') });
        if (!ok) return;
        this.elements.entrySecret.value = '';
        this.elements.entrySecret.dataset.keepSecret = '';
        this.elements.entrySecret.dataset.clearSecret = '1';
        this.elements.entrySecret.placeholder = t('ph_secret_cleared');
        this.elements.entrySecret.focus();
    },

    getFormData() {
        const rawPass = this.elements.entrySecret.value;
        const pass = this.normalizeSecretField(rawPass);
        const user = this.elements.entryUser.value;
        const url = this.elements.entryUrl.value;
        const desc = this.elements.entryDesc.value;

        let content = pass;
        if (pass === '' && this.elements.entrySecret.dataset.keepSecret === '1'
            && this.elements.entrySecret.dataset.clearSecret !== '1') {
             content = '__TALOS_KEEP_SECRET__';
        }
        // clearSecret: leave content as empty string (first line blank)

        if (user) content += `\nUser: ${user}`;
        if (url) content += `\nURL: ${url}`;
        if (desc) content += `\n${desc}`;

        return {
            path: this.elements.entryPath.value,
            original_path: this.elements.entryOriginalPath.value || null,
            content: content
        };
    },

    generatePassword(length = 24, useUpper = true, useNumbers = true, useSymbols = true) {
        const lower = "abcdefghijklmnopqrstuvwxyz";
        const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const nums = "0123456789";
        const syms = "!@#$%^&*()_+~`|}{[]:;?><,./-=";

        let chars = lower;
        if (useUpper) chars += upper;
        if (useNumbers) chars += nums;
        if (useSymbols) chars += syms;

        // Fallback if nothing selected
        if (chars === "") chars = lower;

        return Array.from({length}, () => chars[Math.floor(Math.random() * chars.length)]).join('');
    },

    clearForm() {
        this.elements.form.reset();
        this.elements.entryOriginalPath.value = '';
        this.elements.entrySecret.dataset.keepSecret = '';
        this.elements.entrySecret.dataset.clearSecret = '';
        this.elements.entrySecret.placeholder = t('ph_secret');
        if (this.elements.btnClearSecret) this.elements.btnClearSecret.classList.add('hidden');
        if (this.elements.btnExecuteSecret) {
            this.elements.btnExecuteSecret.disabled = false;
            this.elements.btnExecuteSecret.innerText = t('btn_execute');
        }
    },

    /** Token-shaped secret (Vault unseal / JWT / hex) — not a passphrase with spaces. */
    looksLikeSecretToken(value) {
        if (!value || value.length < 20) return false;
        if (/^[A-Za-z0-9+/=_-]+$/.test(value)) return true;
        if (/^[0-9a-fA-F]+$/.test(value) && value.length >= 32) return true;
        // JWT-ish: header.payload.sig
        if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) return true;
        return false;
    },

    /**
     * Split a stored password (first line of the pass file) into displayable values.
     * Does not rewrite storage. Supported on one line:
     * - quoted CSV: "a","b","c"
     * - whitespace-separated tokens (Vault shares, etc.) when every part looks like a token
     * - otherwise a single value (passphrases with spaces stay intact)
     */
    /** True when a decrypted secret is a multi-value list the card keeps expanded. */
    keepsDecryptedValues(secret) {
        return this.splitSecretValues(secret).length > 1;
    },

    splitSecretValues(secret) {
        if (!secret) return [];
        const trimmed = secret.trim();
        if (!trimmed) return [];

        // Quoted CSV: "a","b","c" or 'a','b'
        const quoted = [...trimmed.matchAll(/"([^"]*)"|'([^']*)'/g)].map(m => m[1] ?? m[2]);
        if (quoted.length > 1) return quoted;

        // Space / tab separated token list (common for Shamir shares pasted on one line).
        // Require ≥2 parts and every part token-shaped so "correct horse battery staple" stays one value.
        if (/\s/.test(trimmed)) {
            const parts = trimmed.split(/\s+/).filter(Boolean);
            if (parts.length > 1 && parts.every((p) => this.looksLikeSecretToken(p))) {
                return parts;
            }
        }

        return [trimmed];
    },

    /**
     * Collapse a multi-line secret field into the pass-file first line.
     * One token per line → space-separated single line (so User:/URL: metadata stay valid).
     */
    normalizeSecretField(raw) {
        if (!raw) return '';
        const lines = raw.split(/\n/).map((s) => s.trim()).filter(Boolean);
        if (lines.length > 1 && lines.every((l) => this.looksLikeSecretToken(l))) {
            return lines.join(' ');
        }
        // Classic pass: only the first line is the password.
        return lines[0] || raw.split('\n')[0] || '';
    },

    renderSecretView(path, text) {
        const viewer = this.elements.viewer;
        viewer.innerHTML = ''; // Clear previous content

        // 1. Parse data
        const lines = text.split('\n');
        const name = path.split('/').pop();
        let user = '', url = '', description = [];

        for (let i = 1; i < lines.length; i++) {
            const line = lines[i];
            if (line.startsWith('User: ')) {
                user = line.substring(6);
            } else if (line.startsWith('URL: ')) {
                url = line.substring(5);
            } else {
                description.push(line);
            }
        }
        const descText = description.join('\n').trim();

        // 2. Create and append title and description
        const titleEl = document.createElement('h2');
        titleEl.className = 'text-2xl font-bold text-green-400 mb-1 tracking-wider';
        titleEl.innerText = name;

        const descEl = document.createElement('p');
        descEl.className = 'text-sm text-zinc-400 mb-8 italic';
        descEl.innerText = descText || t('no_description');

        viewer.appendChild(titleEl);
        viewer.appendChild(descEl);

        // 3. Field rows — fixed action strip before the value so long secrets
        // never shove the buttons around.
        const fieldsContainer = document.createElement('div');
        fieldsContainer.className = 'space-y-5 max-w-2xl';

        const makeActionBtn = (icon, title, onClick) => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.title = title || '';
            btn.className = 'shrink-0 p-1.5 rounded-sm border border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:text-green-400 hover:border-green-900/50 transition-colors select-none touch-manipulation';
            btn.innerHTML = `<i data-lucide="${icon}" class="w-3.5 h-3.5"></i>`;
            if (onClick) btn.onclick = onClick;
            return btn;
        };

        const flashOk = (btn, icon) => {
            btn.innerHTML = '<i data-lucide="check" class="w-3.5 h-3.5 text-green-500"></i>';
            lucide.createIcons();
            setTimeout(() => {
                btn.innerHTML = `<i data-lucide="${icon}" class="w-3.5 h-3.5"></i>`;
                lucide.createIcons();
            }, 1600);
        };

        const createMetadataRow = (label, value) => {
            if (!value) return null;

            const row = document.createElement('div');
            row.className = 'flex items-start gap-3';

            const labelEl = document.createElement('span');
            labelEl.className = 'w-20 shrink-0 pt-1.5 text-zinc-500 text-xs uppercase tracking-widest';
            labelEl.innerText = label;

            const actions = document.createElement('div');
            actions.className = 'flex items-center gap-1 shrink-0 pt-0.5';

            const valueEl = document.createElement('span');
            valueEl.className = 'text-zinc-300 break-all leading-relaxed min-w-0 flex-1';
            valueEl.innerText = value;

            const copyBtn = makeActionBtn('copy', t('copy_all'), () => {
                navigator.clipboard.writeText(value);
                flashOk(copyBtn, 'copy');
            });

            actions.appendChild(copyBtn);
            row.appendChild(labelEl);
            row.appendChild(actions);
            row.appendChild(valueEl);
            return row;
        };

        const passwordRow = document.createElement('div');
        passwordRow.className = 'flex items-start gap-3';

        const passLabel = document.createElement('span');
        passLabel.className = 'w-20 shrink-0 pt-1.5 text-zinc-500 text-xs uppercase tracking-widest';
        passLabel.innerText = t('password');

        const passButtons = document.createElement('div');
        passButtons.className = 'flex items-center gap-1 shrink-0 pt-0.5';

        const passValue = document.createElement('div');
        passValue.className = 'text-zinc-300 font-bold leading-relaxed min-w-0 flex-1';
        passValue.innerText = '••••••••••••';

        let cachedSecret = null;
        let multiValue = false;
        const fetchSecret = async () => {
            if (cachedSecret !== null) return cachedSecret;
            const fullData = await API.decrypt(path, true);
            const text = typeof fullData === 'string' ? fullData : String(fullData ?? '');
            const secret = text.split('\n')[0];
            // Only a multi-value list stays in memory (it stays expanded with
            // per-value controls). A single value is decrypted on every reveal.
            if (this.keepsDecryptedValues(secret)) cachedSecret = secret;
            return secret;
        };

        const renderMaskedValues = (secret) => {
            const values = this.splitSecretValues(secret);
            multiValue = values.length > 1;
            passValue.innerHTML = '';
            passValue.className = 'text-zinc-300 font-bold space-y-2 min-w-0 flex-1';
            values.forEach((val, i) => {
                const item = document.createElement('div');
                item.className = 'flex items-start gap-2';
                const idx = document.createElement('span');
                idx.className = 'text-zinc-600 text-[0.625rem] w-4 shrink-0 pt-1';
                idx.innerText = String(i + 1);
                const textEl = document.createElement('span');
                textEl.className = 'break-all font-mono text-sm min-w-0 flex-1';
                textEl.innerText = '••••••••••••';
                let visible = false;
                let timer = null;
                const showOne = makeActionBtn('eye', t('reveal_value'), (e) => {
                    e.stopPropagation();
                    visible = !visible;
                    textEl.innerText = visible ? val : '••••••••••••';
                    showOne.setAttribute('aria-pressed', String(visible));
                    if (timer) clearTimeout(timer);
                    if (visible) {
                        timer = setTimeout(() => {
                            visible = false;
                            textEl.innerText = '••••••••••••';
                            showOne.setAttribute('aria-pressed', 'false');
                        }, 1500);
                    }
                });
                showOne.setAttribute('aria-pressed', 'false');
                const copyOne = makeActionBtn('copy', t('copy_value'), async (e) => {
                    e.stopPropagation();
                    await navigator.clipboard.writeText(val);
                    flashOk(copyOne, 'copy');
                });
                item.appendChild(idx);
                item.appendChild(showOne);
                item.appendChild(copyOne);
                item.appendChild(textEl);
                passValue.appendChild(item);
            });
            lucide.createIcons();
        };

        const maskPassword = () => {
            if (multiValue && cachedSecret !== null) {
                renderMaskedValues(cachedSecret);
                return;
            }
            passValue.className = 'text-zinc-300 font-bold leading-relaxed min-w-0 flex-1';
            passValue.innerText = '••••••••••••';
        };

        const renderRevealed = (secret) => {
            if (
                secret === '__TALOS_KEEP_SECRET__'
                || secret === '__TALOS_HIDDEN_SECRET__'
                || (typeof secret === 'string' && secret.startsWith('-----BEGIN'))
            ) {
                passValue.className = 'text-amber-400 font-bold break-all whitespace-pre-wrap leading-relaxed min-w-0 flex-1';
                passValue.innerText = t('secret_corrupted_hint');
                return;
            }
            const values = this.splitSecretValues(secret);
            multiValue = values.length > 1;
            if (multiValue) {
                renderMaskedValues(secret);
                return;
            }
            passValue.innerHTML = '';
            passValue.className = 'text-zinc-300 font-bold break-all whitespace-pre-wrap leading-relaxed min-w-0 flex-1';
            passValue.innerText = secret || '';
        };

        // Reveal UX:
        // - Click (or release while loading): decrypt → show 1.5s → auto-hide.
        // - Long press (≥ HOLD_MS): peek while held; release hides.
        let pressed = false;
        let loading = false;
        let revealed = false;
        let hideOnRelease = false;
        let revealSeq = 0;
        let pressStartedAt = 0;
        let autoHideTimer = null;
        const HOLD_MS = 280;
        const AUTO_HIDE_MS = 1500;

        const setEyeIdle = () => {
            showBtn.innerHTML = '<i data-lucide="eye" class="w-3.5 h-3.5"></i>';
            showBtn.classList.remove('text-green-400', 'border-green-800');
            showBtn.setAttribute('aria-pressed', 'false');
            lucide.createIcons();
        };
        const setEyeLoading = () => {
            showBtn.innerHTML = '<i data-lucide="loader-circle" class="w-3.5 h-3.5 animate-spin"></i>';
            showBtn.classList.add('text-green-400', 'border-green-800');
            showBtn.setAttribute('aria-pressed', 'true');
            lucide.createIcons();
        };
        const setEyeRevealing = () => {
            showBtn.innerHTML = '<i data-lucide="eye" class="w-3.5 h-3.5"></i>';
            showBtn.classList.add('text-green-400', 'border-green-800');
            showBtn.setAttribute('aria-pressed', 'true');
            lucide.createIcons();
        };
        const setValueLoading = () => {
            passValue.className = 'text-zinc-500 font-bold leading-relaxed min-w-0 flex-1 inline-flex items-center gap-2';
            passValue.innerHTML = `<i data-lucide="loader-circle" class="w-3.5 h-3.5 animate-spin text-green-400 shrink-0"></i><span>${t('reveal_loading')}</span>`;
            lucide.createIcons();
        };
        const clearAutoHide = () => {
            if (autoHideTimer != null) {
                clearTimeout(autoHideTimer);
                autoHideTimer = null;
            }
        };
        const hidePassword = () => {
            clearAutoHide();
            revealed = false;
            hideOnRelease = false;
            maskPassword();
            setEyeIdle();
        };
        const scheduleAutoHide = () => {
            clearAutoHide();
            autoHideTimer = setTimeout(() => {
                autoHideTimer = null;
                if (revealed && !pressed && !multiValue) hidePassword();
            }, AUTO_HIDE_MS);
        };

        const showBtn = makeActionBtn('eye', t('reveal_hold'), null);
        showBtn.setAttribute('aria-label', t('reveal_hold'));
        showBtn.setAttribute('aria-pressed', 'false');

        const beginPress = async (e) => {
            e.preventDefault();
            e.stopPropagation();
            if (revealed) {
                hidePassword();
                return;
            }
            if (loading) return;
            clearAutoHide();
            pressed = true;
            hideOnRelease = true;
            pressStartedAt = Date.now();
            loading = true;
            const seq = ++revealSeq;
            setEyeLoading();
            setValueLoading();
            try {
                const secret = await fetchSecret();
                if (seq !== revealSeq) return;
                loading = false;
                if (!pressed) hideOnRelease = false;
                renderRevealed(secret);
                revealed = true;
                setEyeRevealing();
                if (!multiValue && (!pressed || !hideOnRelease)) scheduleAutoHide();
            } catch (err) {
                if (seq !== revealSeq) return;
                loading = false;
                pressed = false;
                hideOnRelease = false;
                maskPassword();
                setEyeIdle();
                this.showNotification(t('notif_error', { error: err.message || String(err) }), 'error');
            }
        };

        const endPress = (e) => {
            if (e) {
                e.preventDefault();
                e.stopPropagation();
            }
            if (!pressed && !loading && !revealed) return;
            const heldFor = Date.now() - pressStartedAt;
            pressed = false;
            if (loading) {
                hideOnRelease = false;
                return;
            }
            if (revealed && hideOnRelease) {
                if (heldFor >= HOLD_MS) {
                    hidePassword();
                } else {
                    hideOnRelease = false;
                    if (!multiValue) scheduleAutoHide();
                }
            }
        };

        showBtn.addEventListener('pointerdown', (e) => {
            if (e.button != null && e.button !== 0) return;
            try { showBtn.setPointerCapture(e.pointerId); } catch (_) { /* ignore */ }
            beginPress(e);
        });
        showBtn.addEventListener('pointerup', endPress);
        showBtn.addEventListener('pointercancel', endPress);
        showBtn.addEventListener('lostpointercapture', endPress);
        showBtn.addEventListener('keydown', (e) => {
            if (e.key !== ' ' && e.key !== 'Enter') return;
            if (e.repeat) return;
            beginPress(e);
        });
        showBtn.addEventListener('keyup', (e) => {
            if (e.key !== ' ' && e.key !== 'Enter') return;
            endPress(e);
        });
        showBtn.addEventListener('blur', () => {
            if (pressed) endPress();
        });

        const copyBtn = makeActionBtn('copy', t('copy_all'), async () => {
            try {
                const secret = await fetchSecret();
                const values = this.splitSecretValues(secret);
                const clip = values.length > 1 ? values.join('\n') : secret;
                await navigator.clipboard.writeText(clip);
                flashOk(copyBtn, 'copy');
            } catch (err) {
                this.showNotification(t('notif_copy_fail', { error: err.message || String(err) }), 'error');
            }
        });

        passButtons.appendChild(showBtn);
        passButtons.appendChild(copyBtn);
        passwordRow.appendChild(passLabel);
        passwordRow.appendChild(passButtons);
        passwordRow.appendChild(passValue);

        if (url) fieldsContainer.appendChild(createMetadataRow(t('url'), url));
        if (user) fieldsContainer.appendChild(createMetadataRow(t('user'), user));
        fieldsContainer.appendChild(passwordRow);

        viewer.appendChild(fieldsContainer);

        // @ts-ignore
        lucide.createIcons();
    },

    openDevicesModal() { document.getElementById('devices-modal').classList.remove('hidden'); },
    closeDevicesModal() { document.getElementById('devices-modal').classList.add('hidden'); },

    /** Trusted devices list. Text only (labels are user input): no innerHTML with data. */
    renderDevices(devices, onRevoke) {
        const list = document.getElementById('devices-list');
        const empty = document.getElementById('devices-empty');
        const revokeAll = document.getElementById('btn-revoke-all-devices');
        list.replaceChildren();
        empty.classList.toggle('hidden', devices.length > 0);
        revokeAll.classList.toggle('hidden', devices.length === 0);
        const fmt = (secs) => (secs ? new Date(secs * 1000).toLocaleString() : '—');
        devices.forEach((d) => {
            const li = document.createElement('li');
            li.className = 'flex items-center justify-between gap-4 border border-zinc-900 p-3';
            const info = document.createElement('div');
            const name = document.createElement('div');
            name.className = 'text-zinc-200 font-bold';
            name.textContent = d.label + (d.current ? ` · ${t('devices_this')}` : '');
            const meta = document.createElement('div');
            meta.className = 'text-zinc-500 text-[0.625rem]';
            meta.textContent = t('devices_meta', {
                expires: fmt(d.expires_at),
                used: fmt(d.last_used_at),
            });
            info.append(name, meta);
            const btn = document.createElement('button');
            btn.className = 'text-[0.625rem] uppercase text-red-400 hover:text-red-300 shrink-0';
            btn.textContent = t('devices_revoke');
            btn.onclick = () => onRevoke(d);
            li.append(info, btn);
            list.appendChild(li);
        });
    },

    renderAuditLogs(logs) {
        this.elements.auditTableBody.innerHTML = '';
        logs.forEach(log => {
            const row = document.createElement('tr');
            row.className = 'border-b border-zinc-900/50 hover:bg-zinc-900/30 transition-colors';

            let actionColor = 'text-zinc-300';
            if (log.action.includes('SUCCESS') || log.action.includes('SAVE') || log.action.includes('BACKUP')) actionColor = 'text-green-400';
            if (log.action.includes('FAILURE') || log.action.includes('DELETE')) actionColor = 'text-red-400';
            if (log.action.includes('DECRYPT')) actionColor = 'text-blue-400';
            if (log.action.includes('LOGOUT')) actionColor = 'text-yellow-500';

            row.innerHTML = `
                <td class="py-2 text-zinc-500 text-xs">${new Date(log.timestamp + 'Z').toLocaleString()}</td>
                <td class="py-2 font-bold ${actionColor}">${log.action}</td>
                <td class="py-2 text-zinc-300">${log.target}</td>
                <td class="py-2 text-zinc-400">${log.ip_address || '-'}</td>
                <td class="py-2 text-zinc-500 text-xs truncate max-w-xs" title="${log.user_agent || ''}">${log.user_agent || '-'}</td>
                <td class="py-2 text-zinc-400">${log.auth_method || 'system'}</td>
            `;
            this.elements.auditTableBody.appendChild(row);
        });
    }
};