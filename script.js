document.addEventListener('DOMContentLoaded', () => {
    const customerForm = document.getElementById('customerForm');
    const customerList = document.getElementById('customerList');
    const customerCount = document.getElementById('customerCount');
    const emptyState = document.getElementById('emptyState');
    const tableContainer = document.querySelector('.table-container');

    // Modal elements
    const addPawnModal = document.getElementById('addPawnModal');
    const viewPawnModal = document.getElementById('viewPawnModal');
    const paymentModal = document.getElementById('paymentModal');
    const cardReceiptModal = document.getElementById('cardReceiptModal');
    const closeAddPawn = document.getElementById('closeAddPawn');
    const closeViewPawn = document.getElementById('closeViewPawn');
    const closePayment = document.getElementById('closePayment');
    const closeCardReceipt = document.getElementById('closeCardReceipt');
    const addPawnForm = document.getElementById('addPawnForm');
    const paymentForm = document.getElementById('paymentForm');
    const cardReceiptForm = document.getElementById('cardReceiptForm');
    const meltForm = document.getElementById('meltForm');
    const savePrintCardBtn = document.getElementById('savePrintCardBtn');
    
    // Navigation & Rokad Elements
    const navDashboardBtn = document.getElementById('navDashboardBtn');
    const navRokadBtn = document.getElementById('navRokadBtn');
    const navAnalyticsBtn = document.getElementById('navAnalyticsBtn');
    const dashboardView = document.getElementById('dashboardView');
    const rokadView = document.getElementById('rokadView');
    const analyticsView = document.getElementById('analyticsView');
    
    // Analytics Elements
    const analyticsStartDate = document.getElementById('analyticsStartDate');
    const analyticsEndDate = document.getElementById('analyticsEndDate');
    const fetchAnalyticsBtn = document.getElementById('fetchAnalyticsBtn');
    const downloadAnalyticsBtn = document.getElementById('downloadAnalyticsBtn');
    const analyticsTotalJama = document.getElementById('analyticsTotalJama');
    const analyticsTotalNaame = document.getElementById('analyticsTotalNaame');
    const analyticsNetFlow = document.getElementById('analyticsNetFlow');
    let analyticsChartInstance = null;
    
    const rokadDateInput = document.getElementById('rokadDateInput');
    const fetchRokadBtn = document.getElementById('fetchRokadBtn');
    const downloadRokadBtn = document.getElementById('downloadRokadBtn');
    const rokadJamaList = document.getElementById('rokadJamaList');
    const rokadNaameList = document.getElementById('rokadNaameList');
    const rokadTotalJama = document.getElementById('rokadTotalJama');
    const rokadTotalNaame = document.getElementById('rokadTotalNaame');
    const rokadNetFlow = document.getElementById('rokadNetFlow');

    const pawnCustomerIdInput = document.getElementById('pawnCustomerId');
    const payPawnIdInput = document.getElementById('payPawnId');
    const viewPawnCustomerName = document.getElementById('viewPawnCustomerName');
    const pawnList = document.getElementById('pawnList');
    const paymentHistoryList = document.getElementById('paymentHistoryList');
    const pawnEmptyState = document.getElementById('pawnEmptyState');
    const pawnTable = document.getElementById('pawnTable');

    // Dashboard & Overdue
    const dashTotalPrincipal = document.getElementById('dashTotalPrincipal');
    const dashTotalInterest = document.getElementById('dashTotalInterest');
    const dashTotalReleased = document.getElementById('dashTotalReleased');
    const overdueList = document.getElementById('overdueList');
    const overdueCount = document.getElementById('overdueCount');
    const overdueEmptyState = document.getElementById('overdueEmptyState');
    const customerSearch = document.getElementById('customerSearch');
    
    // Risk & Rates (Unified into Top Header Pill + Modal)
    const highRiskList = document.getElementById('highRiskList');
    const highRiskCount = document.getElementById('highRiskCount');
    const highRiskEmptyState = document.getElementById('highRiskEmptyState');

    // API Base URL
    const API_URL = '/api';

    let customers = [];
    let filteredCustomers = [];
    let currentRole = 'staff';

    // Automatically tag mutating /api/ requests with current actor role for Audit Log accuracy
    if (!window.__ljsFetchWrapped) {
        window.__ljsFetchWrapped = true;
        const _origFetch = window.fetch.bind(window);
        window.fetch = function(input, init) {
            try {
                const url = typeof input === 'string' ? input : (input && input.url) || '';
                const method = String((init && init.method) || (input && input.method) || 'GET').toUpperCase();
                if (url.includes('/api/') && ['POST', 'PUT', 'DELETE'].includes(method)) {
                    const nextInit = Object.assign({}, init || {});
                    const hdrs = new Headers(nextInit.headers || {});
                    if (!hdrs.has('X-Actor-Role')) {
                        hdrs.set('X-Actor-Role', currentRole || localStorage.getItem('user_role') || 'staff');
                    }
                    nextInit.headers = hdrs;
                    return _origFetch(input, nextInit);
                }
            } catch (e) {}
            return _origFetch(input, init);
        };
    }
    let selectedGateRole = 'admin';
    let isDataInitialized = false;

    // Security Gate Element References
    const adminSecurityGate = document.getElementById('adminSecurityGate');
    const gatePinInput = document.getElementById('gatePinInput');
    const gatePinLabel = document.getElementById('gatePinLabel');
    const gateErrorMsg = document.getElementById('gateErrorMsg');
    const tabAdminRole = document.getElementById('tabAdminRole');
    const tabStaffRole = document.getElementById('tabStaffRole');

    // Role Switcher Element Refs
    const roleIndicator = document.getElementById('roleIndicator');
    const switchRoleBtn = document.getElementById('switchRoleBtn');
    const pendingApprovalsBox = document.getElementById('pendingApprovalsBox');
    const pendingApprovalsCount = document.getElementById('pendingApprovalsCount');
    const pendingApprovalsList = document.getElementById('pendingApprovalsList');
    const pendingApprovalsEmptyState = document.getElementById('pendingApprovalsEmptyState');
    const kpiCardsWrap = document.getElementById('kpiCardsWrap');

    window.setSecurityRole = function(role) {
        selectedGateRole = role;
        if (tabAdminRole) tabAdminRole.classList.toggle('active', role === 'admin');
        if (tabStaffRole) tabStaffRole.classList.toggle('active', role === 'staff');
        if (gatePinLabel) {
            gatePinLabel.textContent = role === 'admin' 
                ? 'Enter Admin Master Security PIN:' 
                : 'Enter Staff Counter Security PIN:';
        }
        if (gatePinInput) {
            gatePinInput.value = '';
            gatePinInput.placeholder = role === 'admin' ? '••••••' : '••••';
            gatePinInput.focus();
        }
        if (gateErrorMsg) gateErrorMsg.style.display = 'none';
    };

    window.pressGateKey = function(key) {
        if (!gatePinInput) return;
        if (gatePinInput.value.length < 8) {
            gatePinInput.value += key;
        }
        if (gateErrorMsg) gateErrorMsg.style.display = 'none';
    };

    window.clearGatePin = function() {
        if (gatePinInput) {
            gatePinInput.value = '';
            gatePinInput.focus();
        }
        if (gateErrorMsg) gateErrorMsg.style.display = 'none';
    };

    window.backspaceGatePin = function() {
        if (gatePinInput && gatePinInput.value.length > 0) {
            gatePinInput.value = gatePinInput.value.slice(0, -1);
        }
        if (gateErrorMsg) gateErrorMsg.style.display = 'none';
    };

    window.toggleGatePinVisibility = function() {
        if (!gatePinInput) return;
        gatePinInput.type = gatePinInput.type === 'password' ? 'text' : 'password';
    };

    window.handleSecurityLogin = async function(e) {
        if (e && e.preventDefault) e.preventDefault();
        if (!gatePinInput) return;

        const pin = gatePinInput.value.trim();
        if (!pin) {
            showGateError('Please enter your security PIN.');
            return;
        }

        const submitBtn = document.getElementById('gateSubmitBtn');
        if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.innerHTML = '<span>⏳</span> Verifying PIN...';
        }

        try {
            const res = await fetch(`${API_URL}/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ pin, role: selectedGateRole })
            });
            const data = await res.json();

            if (!res.ok || !data.success) {
                showGateError(data.error || 'Incorrect PIN! Please enter a valid security PIN.');
                if (gatePinInput) gatePinInput.value = '';
                return;
            }

            // Save active session
            const session = {
                role: data.role,
                name: data.name,
                token: data.token,
                expiresAt: Date.now() + (24 * 60 * 60 * 1000)
            };
            localStorage.setItem('ljs_admin_session', JSON.stringify(session));
            localStorage.setItem('user_role', data.role);
            sessionStorage.setItem('ljs_admin_session', JSON.stringify(session));

            currentRole = data.role;
            if (adminSecurityGate) adminSecurityGate.classList.add('hidden');

            updateRoleUI();

            if (!isDataInitialized) {
                initializeApplicationData();
            }
        } catch (err) {
            console.error('Login error:', err);
            showGateError('Could not connect to server. Please try again.');
        } finally {
            if (submitBtn) {
                submitBtn.disabled = false;
                submitBtn.innerHTML = '<span>🔓</span> Unlock Dashboard';
            }
        }
    };

    function showGateError(msg) {
        if (gateErrorMsg) {
            gateErrorMsg.textContent = msg;
            gateErrorMsg.style.display = 'block';
            gateErrorMsg.style.animation = 'none';
            void gateErrorMsg.offsetWidth; // trigger reflow
            gateErrorMsg.style.animation = 'shakeError 0.3s ease';
        }
    }

    window.handleAdminLogout = function() {
        if (confirm('Are you sure you want to log out?')) {
            localStorage.removeItem('ljs_admin_session');
            localStorage.removeItem('user_role');
            localStorage.removeItem('ljs_session_role');
            sessionStorage.clear();
            window.location.href = '/index.html';
        }
    };

    function checkAdminSession() {
        const sessionStr = localStorage.getItem('ljs_admin_session') || sessionStorage.getItem('ljs_admin_session');
        if (!sessionStr) {
            if (adminSecurityGate) adminSecurityGate.classList.remove('hidden');
            if (gatePinInput) gatePinInput.focus();
            return false;
        }

        try {
            const session = JSON.parse(sessionStr);
            if (!session.token || !session.expiresAt || Date.now() > session.expiresAt) {
                localStorage.removeItem('ljs_admin_session');
                sessionStorage.removeItem('ljs_admin_session');
                if (adminSecurityGate) adminSecurityGate.classList.remove('hidden');
                if (gatePinInput) gatePinInput.focus();
                return false;
            }

            currentRole = session.role || 'staff';
            if (adminSecurityGate) adminSecurityGate.classList.add('hidden');
            updateRoleUI();
            initializeApplicationData();
            return true;
        } catch (err) {
            if (adminSecurityGate) adminSecurityGate.classList.remove('hidden');
            return false;
        }
    }

    function initializeApplicationData() {
        if (isDataInitialized) return;
        isDataInitialized = true;
        fetchCustomers();
        fetchDashboard();
        if (currentRole === 'admin') {
            fetchPendingApprovals();
        }
    }

    function updateRoleUI() {
        if (roleIndicator) roleIndicator.textContent = currentRole === 'admin' ? '👑 Mode: Admin Owner' : '👨‍💼 Mode: Staff Counter';
        if (switchRoleBtn) switchRoleBtn.textContent = currentRole === 'admin' ? 'Switch to Staff' : 'Switch to Admin';

        const highRiskBox = document.querySelector('.high-risk-box');
        const overdueBox = document.querySelector('.overdue-box');
        const navInterestLedgerBtn = document.getElementById('navInterestLedgerBtn');
        const navAuditLogBtn = document.getElementById('navAuditLogBtn');
        const aiTriggerBtn = document.getElementById('aiAssistantTriggerBtn');

        if (aiTriggerBtn) {
            aiTriggerBtn.style.display = currentRole === 'admin' ? 'flex' : 'none';
        }

        if (currentRole === 'staff') {
            if (kpiCardsWrap) kpiCardsWrap.style.display = 'none';
            if (pendingApprovalsBox) pendingApprovalsBox.style.display = 'none';
            if (highRiskBox) highRiskBox.style.display = 'none';
            if (overdueBox) overdueBox.style.display = 'none';
            if (navInterestLedgerBtn) navInterestLedgerBtn.style.display = 'none';
            if (navAuditLogBtn) navAuditLogBtn.style.display = 'none';
            
            // Hide delete buttons in staff mode
            document.querySelectorAll('.delete-btn').forEach(btn => btn.style.display = 'none');
        } else {
            if (kpiCardsWrap) kpiCardsWrap.style.display = 'grid';
            if (pendingApprovalsBox) pendingApprovalsBox.style.display = 'block';
            if (highRiskBox) highRiskBox.style.display = 'block';
            if (overdueBox) overdueBox.style.display = 'block';
            if (navInterestLedgerBtn) navInterestLedgerBtn.style.display = 'inline-flex';
            if (navAuditLogBtn) navAuditLogBtn.style.display = 'inline-flex';

            // Show delete buttons in admin mode
            document.querySelectorAll('.delete-btn').forEach(btn => btn.style.display = 'inline-block');
            fetchPendingApprovals();
        }
    }

    if (switchRoleBtn) {
        switchRoleBtn.onclick = async () => {
            if (currentRole === 'admin') {
                currentRole = 'staff';
                localStorage.setItem('user_role', 'staff');
                const sessionStr = localStorage.getItem('ljs_admin_session');
                if (sessionStr) {
                    try {
                        const sess = JSON.parse(sessionStr);
                        sess.role = 'staff';
                        localStorage.setItem('ljs_admin_session', JSON.stringify(sess));
                    } catch(e){}
                }
                updateRoleUI();
                alert('👨‍💼 Switched to Staff Counter Mode!\nEntries will now go to Admin Approval Queue before updating database.');
            } else {
                const pin = prompt('🔑 Enter Master Security PIN to switch to Admin Owner Mode:');
                if (!pin) return;
                try {
                    const res = await fetch(`${API_URL}/auth/login`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ pin: pin.trim(), role: 'admin' })
                    });
                    const data = await res.json();
                    if (data.success && data.role === 'admin') {
                        currentRole = 'admin';
                        localStorage.setItem('user_role', 'admin');
                        const sess = {
                            role: 'admin',
                            name: data.name,
                            token: data.token,
                            expiresAt: Date.now() + (24 * 60 * 60 * 1000)
                        };
                        localStorage.setItem('ljs_admin_session', JSON.stringify(sess));
                        updateRoleUI();
                        alert('👑 Switched to Admin Owner Mode!');
                    } else {
                        alert('❌ Incorrect Security PIN! Access denied.');
                    }
                } catch(e) {
                    alert('❌ Verification failed: ' + e.message);
                }
            }
        };
    }

    // Fetch and render pending approvals for Admin
    async function fetchPendingApprovals() {
        if (currentRole !== 'admin' || !pendingApprovalsList) return;
        try {
            const res = await fetch(`${API_URL}/admin/pending`);
            const data = await res.json();
            const list = data.pending || [];

            if (pendingApprovalsCount) pendingApprovalsCount.textContent = list.length;

            if (list.length === 0) {
                if (pendingApprovalsEmptyState) pendingApprovalsEmptyState.style.display = 'block';
                if (pendingApprovalsList.parentElement) pendingApprovalsList.parentElement.style.display = 'none';
            } else {
                if (pendingApprovalsEmptyState) pendingApprovalsEmptyState.style.display = 'none';
                if (pendingApprovalsList.parentElement) pendingApprovalsList.parentElement.style.display = 'block';

                pendingApprovalsList.innerHTML = list.map(r => {
                    const d = r.data || {};
                    let desc = '';
                    let badge = '';

                    if (r.type === 'NEW_CUSTOMER') {
                        badge = '<span class="badge" style="background:#e0e7ff; color:#3730a3;">👤 New Customer</span>';
                        desc = `Name: <strong>${escapeHtml(d.name)}</strong> | Phone: ${escapeHtml(d.phone)}`;
                    } else if (r.type === 'ADD_PAWN') {
                        badge = '<span class="badge" style="background:#fef3c7; color:#92400e;">📦 New Gehna</span>';
                        desc = `Item: <strong>${escapeHtml(d.description)}</strong> | Amount: ₹${d.amount} | Weight: ${d.item_weight_grams || 0}g (${d.item_metal_type || 'Gold'})`;
                    } else if (r.type === 'RECEIVE_PAYMENT') {
                        badge = '<span class="badge" style="background:#dcfce7; color:#15803d;">💰 Receive Payment</span>';
                        desc = `Amount: <strong>₹${d.amount}</strong> | Type: ${escapeHtml(d.payment_type)}`;
                    }

                    return `
                    <tr>
                        <td style="vertical-align: top;"><small>${formatDate(r.created_at)}</small><br><strong>${escapeHtml(r.staff_name || 'Staff')}</strong></td>
                        <td style="vertical-align: top;">${badge}</td>
                        <td style="vertical-align: top; font-size:0.9rem;">${desc}</td>
                        <td style="vertical-align: top; text-align: right; min-width: 140px;">
                            <button class="btn-approve btn-primary" data-id="${r.id}" style="padding: 0.4rem 0.75rem; font-size: 0.8rem; background: var(--success); width: auto;">✅ Approve</button>
                            <button class="btn-reject btn-primary" data-id="${r.id}" style="padding: 0.4rem 0.75rem; font-size: 0.8rem; background: var(--error); width: auto; margin-left: 0.3rem;">❌ Reject</button>
                        </td>
                    </tr>
                    `;
                }).join('');
            }
        } catch (err) {
            console.error('Error fetching pending approvals:', err);
        }
    }

    if (pendingApprovalsList) {
        pendingApprovalsList.addEventListener('click', async (e) => {
            if (e.target.classList.contains('btn-approve')) {
                const btn = e.target;
                if (btn.disabled) return;
                btn.disabled = true;
                btn.textContent = 'Approving...';
                const id = btn.getAttribute('data-id');
                try {
                    const res = await fetch(`${API_URL}/admin/approve/${id}`, { method: 'POST' });
                    const data = await res.json();
                    if (!res.ok) throw new Error(data.error || 'Approval failed');
                    alert('✅ ' + data.message);
                    fetchCustomers();
                    fetchDashboard();
                    fetchPendingApprovals();
                } catch (err) {
                    alert('❌ Error: ' + err.message);
                    btn.disabled = false;
                    btn.textContent = '✅ Approve';
                }
            }

            if (e.target.classList.contains('btn-reject')) {
                const btn = e.target;
                if (btn.disabled) return;
                btn.disabled = true;
                btn.textContent = 'Rejecting...';
                const id = btn.getAttribute('data-id');
                try {
                    const res = await fetch(`${API_URL}/admin/reject/${id}`, { method: 'POST' });
                    const data = await res.json();
                    if (!res.ok) throw new Error(data.error || 'Rejection failed');
                    alert('❌ Request rejected.');
                    fetchPendingApprovals();
                } catch (err) {
                    alert('❌ Error: ' + err.message);
                    btn.disabled = false;
                    btn.textContent = '❌ Reject';
                }
            }
        });
    }

    // Check authentication and initialize UI
    checkAdminSession();

    // Set default date for Rokad
    if (rokadDateInput) rokadDateInput.valueAsDate = new Date();

    // Set default dates for Analytics (Last 30 days)
    if (analyticsStartDate && analyticsEndDate) {
        const end = new Date();
        const start = new Date();
        start.setDate(start.getDate() - 30);
        analyticsEndDate.valueAsDate = end;
        analyticsStartDate.valueAsDate = start;
    }

    // Helper function for mutually exclusive view switching
    function hideAllViews() {
        if (dashboardView) dashboardView.style.display = 'none';
        if (rokadView) rokadView.style.display = 'none';
        if (analyticsView) analyticsView.style.display = 'none';
        const khaataViewEl = document.getElementById('khaataView');
        if (khaataViewEl) khaataViewEl.style.display = 'none';
        const recoveryViewEl = document.getElementById('recoveryView');
        if (recoveryViewEl) recoveryViewEl.style.display = 'none';
        const billingViewEl = document.getElementById('billingView');
        if (billingViewEl) billingViewEl.style.display = 'none';

        if (navDashboardBtn) navDashboardBtn.classList.remove('active-tab');
        if (navRokadBtn) navRokadBtn.classList.remove('active-tab');
        if (navAnalyticsBtn) navAnalyticsBtn.classList.remove('active-tab');
        const navKhaataBtnEl = document.getElementById('navKhaataBtn');
        if (navKhaataBtnEl) navKhaataBtnEl.classList.remove('active-tab');
        const navRecoveryBtnEl = document.getElementById('navRecoveryBtn');
        if (navRecoveryBtnEl) navRecoveryBtnEl.classList.remove('active-tab');
        const navBillingBtnEl = document.getElementById('navBillingBtn');
        if (navBillingBtnEl) navBillingBtnEl.classList.remove('active-tab');
    }

    function setMobileBottomNavActive(tabKey) {
        const mobileNav = document.getElementById('mobileBottomNav');
        if (!mobileNav) return;
        mobileNav.querySelectorAll('.mobile-nav-item').forEach(btn => {
            btn.classList.toggle('active', btn.getAttribute('data-tab') === tabKey);
        });
    }

    function scrollTabIntoView(btn) {
        if (btn && typeof btn.scrollIntoView === 'function') {
            btn.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' });
        }
    }

    // Navigation Logic
    const navBillingBtn = document.getElementById('navBillingBtn');
    const billingView = document.getElementById('billingView');
    if (navBillingBtn && billingView) {
        navBillingBtn.addEventListener('click', () => {
            hideAllViews();
            billingView.style.display = 'block';
            navBillingBtn.classList.add('active-tab');
            setMobileBottomNavActive('billing');
            scrollTabIntoView(navBillingBtn);
            if (window.fetchBills) window.fetchBills();
        });
    }
    if (navDashboardBtn) {
        navDashboardBtn.addEventListener('click', () => {
            hideAllViews();
            dashboardView.style.display = 'block';
            navDashboardBtn.classList.add('active-tab');
            setMobileBottomNavActive('dashboard');
            scrollTabIntoView(navDashboardBtn);
            fetchDashboard();
        });
    }

    if (navRokadBtn) {
        navRokadBtn.addEventListener('click', () => {
            hideAllViews();
            rokadView.style.display = 'block';
            navRokadBtn.classList.add('active-tab');
            setMobileBottomNavActive('rokad');
            scrollTabIntoView(navRokadBtn);
            fetchRokad(rokadDateInput.value);
        });
    }
    
    if (navAnalyticsBtn) {
        navAnalyticsBtn.addEventListener('click', () => {
            hideAllViews();
            if (analyticsView) analyticsView.style.display = 'block';
            if (navAnalyticsBtn) navAnalyticsBtn.classList.add('active-tab');
            setMobileBottomNavActive('analytics');
            scrollTabIntoView(navAnalyticsBtn);
            fetchAnalytics(analyticsStartDate.value, analyticsEndDate.value);
        });
    }

    const navKhaataBtn = document.getElementById('navKhaataBtn');
    const khaataView = document.getElementById('khaataView');
    if (navKhaataBtn && khaataView) {
        navKhaataBtn.addEventListener('click', () => {
            hideAllViews();
            khaataView.style.display = 'block';
            navKhaataBtn.classList.add('active-tab');
            setMobileBottomNavActive('khaata');
            scrollTabIntoView(navKhaataBtn);
            
            const khaataCustomerSearch = document.getElementById('khaataCustomerSearch');
            if (khaataCustomerSearch) khaataCustomerSearch.focus();
        });
    }

    // Wire Mobile Bottom Navigation Bar clicks
    const mobileBottomNavEl = document.getElementById('mobileBottomNav');
    if (mobileBottomNavEl) {
        mobileBottomNavEl.querySelectorAll('.mobile-nav-item').forEach(btn => {
            btn.addEventListener('click', () => {
                const tab = btn.getAttribute('data-tab');
                window.switchAppTab(tab);
                window.scrollTo({ top: 0, behavior: 'smooth' });
            });
        });
    }

    if (fetchRokadBtn) {
        fetchRokadBtn.addEventListener('click', () => {
            fetchRokad(rokadDateInput.value);
        });
    }

    if (fetchAnalyticsBtn) {
        fetchAnalyticsBtn.addEventListener('click', () => {
            fetchAnalytics(analyticsStartDate.value, analyticsEndDate.value);
        });
    }

    if (downloadRokadBtn) {
        downloadRokadBtn.addEventListener('click', () => {
            if (rokadDateInput.value) {
                window.location.href = `${API_URL}/reports/export?startDate=${rokadDateInput.value}&endDate=${rokadDateInput.value}`;
            }
        });
    }

    if (downloadAnalyticsBtn) {
        downloadAnalyticsBtn.addEventListener('click', () => {
            if (analyticsStartDate.value && analyticsEndDate.value) {
                window.location.href = `${API_URL}/reports/export?startDate=${analyticsStartDate.value}&endDate=${analyticsEndDate.value}`;
            }
        });
    }

    async function fetchAnalytics(startDate, endDate) {
        try {
            const response = await fetch(`${API_URL}/reports/analytics?startDate=${startDate}&endDate=${endDate}`);
            const data = await response.json();
            
            // Generate full date range array to ensure all days are plotted even if 0
            const start = new Date(startDate);
            const end = new Date(endDate);
            const labels = [];
            const jamaData = [];
            const naameData = [];
            let totalJama = 0;
            let totalNaame = 0;
            
            // Create maps for quick lookup
            const jamaMap = {};
            const naameMap = {};
            if (data.jama) data.jama.forEach(d => jamaMap[d.day] = d.total);
            if (data.naame) data.naame.forEach(d => naameMap[d.day] = d.total);

            // Loop through each day in range
            for (let d = new Date(start); d <= end; d.setDate(d.getDate() + 1)) {
                const dayStr = d.toISOString().split('T')[0]; // YYYY-MM-DD
                // Short date format for x-axis
                const displayDate = d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short' });
                labels.push(displayDate);
                
                const j = jamaMap[dayStr] || 0;
                const n = naameMap[dayStr] || 0;
                
                jamaData.push(j);
                naameData.push(n);
                
                totalJama += j;
                totalNaame += n;
            }

            // Update Summary Cards
            if (analyticsTotalJama) analyticsTotalJama.innerText = '₹' + totalJama.toLocaleString('en-IN');
            if (analyticsTotalNaame) analyticsTotalNaame.innerText = '₹' + totalNaame.toLocaleString('en-IN');
            if (analyticsNetFlow) {
                const net = totalJama - totalNaame;
                analyticsNetFlow.innerText = (net >= 0 ? '+' : '') + '₹' + net.toLocaleString('en-IN');
                analyticsNetFlow.style.color = net >= 0 ? 'var(--success)' : 'var(--error)';
            }

            // Draw Chart
            const ctx = document.getElementById('analyticsChart');
            if (!ctx) return;

            if (analyticsChartInstance) {
                analyticsChartInstance.destroy();
            }

            analyticsChartInstance = new Chart(ctx, {
                type: 'line',
                data: {
                    labels: labels,
                    datasets: [
                        {
                            label: 'Money In (Jama)',
                            data: jamaData,
                            borderColor: '#10b981', // var(--success)
                            backgroundColor: 'rgba(16, 185, 129, 0.1)',
                            borderWidth: 2,
                            tension: 0.3,
                            fill: true
                        },
                        {
                            label: 'Money Out (Naame)',
                            data: naameData,
                            borderColor: '#ef4444', // var(--error)
                            backgroundColor: 'rgba(239, 68, 68, 0.1)',
                            borderWidth: 2,
                            tension: 0.3,
                            fill: true
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    interaction: {
                        mode: 'index',
                        intersect: false,
                    },
                    plugins: {
                        legend: { position: 'top' },
                        tooltip: {
                            callbacks: {
                                label: function(context) {
                                    let label = context.dataset.label || '';
                                    if (label) {
                                        label += ': ';
                                    }
                                    if (context.parsed.y !== null) {
                                        label += '₹' + context.parsed.y.toLocaleString('en-IN');
                                    }
                                    return label;
                                }
                            }
                        }
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            ticks: {
                                callback: function(value) {
                                    return '₹' + value.toLocaleString('en-IN');
                                }
                            }
                        }
                    }
                }
            });

            // Populate Breakdown Table
            const tbody = document.getElementById('analyticsTableBody');
            if (tbody) {
                // We will populate in reverse order (newest first)
                let tableHtml = '';
                // labels, jamaData, naameData are arrays of the same length
                for (let i = labels.length - 1; i >= 0; i--) {
                    const jama = jamaData[i];
                    const naame = naameData[i];
                    if (jama === 0 && naame === 0) continue; // Skip empty days for cleaner table
                    
                    const net = jama - naame;
                    const netColor = net >= 0 ? 'var(--success)' : 'var(--error)';
                    const netPrefix = net > 0 ? '+' : '';
                    
                    tableHtml += `
                        <tr>
                            <td><strong>${labels[i]}</strong></td>
                            <td style="color: var(--success); text-align: right; font-weight: bold;">₹${jama.toLocaleString('en-IN')}</td>
                            <td style="color: var(--error); text-align: right; font-weight: bold;">₹${naame.toLocaleString('en-IN')}</td>
                            <td style="color: ${netColor}; text-align: right; font-weight: bold;">${netPrefix}₹${net.toLocaleString('en-IN')}</td>
                        </tr>
                    `;
                }
                
                if (!tableHtml) {
                    tableHtml = '<tr><td colspan="4" style="text-align: center; color: var(--text-secondary);">No transactions in this period.</td></tr>';
                }
                
                tbody.innerHTML = tableHtml;
            }

        } catch (error) {
            console.error('Error fetching analytics:', error);
        }
    }

    async function fetchRokad(dateStr) {
        if (!dateStr) return;
        try {
            rokadJamaList.innerHTML = '<tr><td colspan="3">Loading...</td></tr>';
            rokadNaameList.innerHTML = '<tr><td colspan="3">Loading...</td></tr>';
            
            const response = await fetch(`${API_URL}/reports/rokad?date=${dateStr}`);
            const data = await response.json();
            
            // Render Naame (Right / New Pawns)
            if (data.newPawns && data.newPawns.length > 0) {
                rokadNaameList.innerHTML = data.newPawns.map(p => `
                    <tr>
                        <td><strong>${escapeHtml(p.customer_name)}</strong></td>
                        <td>${escapeHtml(p.description)}</td>
                        <td style="text-align:right; font-weight:bold; color:var(--error);">₹${parseFloat(p.amount).toFixed(0)}</td>
                    </tr>
                `).join('');
            } else {
                rokadNaameList.innerHTML = '<tr><td colspan="3" style="text-align:center; color:gray;">No items kept today.</td></tr>';
            }
            rokadTotalNaame.innerText = '₹' + (data.totalNaame || 0).toLocaleString('en-IN');

            // Render Jama (Left / Released & Payments)
            let jamaRows = [];
            if (data.releasedPawns && data.releasedPawns.length > 0) {
                jamaRows = jamaRows.concat(data.releasedPawns.map(p => {
                    const payBadge = p.payment_type 
                        ? `<span class="badge" style="background:#e0e7ff; color:#3730a3; font-size:0.7rem; margin-left:4px;">💳 ${escapeHtml(p.payment_type)}</span>` 
                        : '';
                    return `
                    <tr>
                        <td><strong>${escapeHtml(p.customer_name)}</strong></td>
                        <td>
                            ${escapeHtml(p.description)}<br>
                            <span class="badge" style="background:#d1fae5; color:#059669; font-size:0.7rem;">Released (Interest: ₹${parseFloat(p.calculated_interest || 0).toFixed(0)})</span>
                            ${payBadge}
                        </td>
                        <td style="text-align:right; font-weight:bold; color:var(--success);">₹${parseFloat(p.final_collection).toFixed(0)}</td>
                    </tr>
                    `;
                }));
            }
            if (data.payments && data.payments.length > 0) {
                jamaRows = jamaRows.concat(data.payments.map(p => `
                    <tr>
                        <td><strong>${escapeHtml(p.customer_name)}</strong></td>
                        <td>
                            ${p.description ? escapeHtml(p.description) + '<br>' : ''}
                            <span class="badge" style="background:#fef08a; color:#854d0e; font-size:0.7rem;">${escapeHtml(p.payment_type || 'Partial Payment')}</span>
                        </td>
                        <td style="text-align:right; font-weight:bold; color:var(--success);">₹${parseFloat(p.amount).toFixed(0)}</td>
                    </tr>
                `));
            }
            
            if (jamaRows.length > 0) {
                rokadJamaList.innerHTML = jamaRows.join('');
            } else {
                rokadJamaList.innerHTML = '<tr><td colspan="3" style="text-align:center; color:gray;">No collections today.</td></tr>';
            }
            rokadTotalJama.innerText = '₹' + (data.totalJama || 0).toLocaleString('en-IN');

            // Net Flow
            const netFlow = (data.totalJama || 0) - (data.totalNaame || 0);
            rokadNetFlow.innerText = (netFlow >= 0 ? '+' : '') + '₹' + netFlow.toLocaleString('en-IN');
            rokadNetFlow.style.color = netFlow >= 0 ? 'var(--success)' : 'var(--error)';

        } catch (error) {
            console.error('Error fetching rokad:', error);
            rokadJamaList.innerHTML = '<tr><td colspan="3" style="color:red;">Error loading data</td></tr>';
            rokadNaameList.innerHTML = '<tr><td colspan="3" style="color:red;">Error loading data</td></tr>';
        }
    }

    // Handle form submission
    customerForm.addEventListener('submit', async (e) => {
        e.preventDefault();

        const name = document.getElementById('name').value.trim();
        const phone = document.getElementById('phone').value.trim();
        const email = document.getElementById('email').value.trim();
        const dob = document.getElementById('dob').value;

        if (currentRole === 'staff') {
            try {
                const response = await fetch(`${API_URL}/staff/submit`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        type: 'NEW_CUSTOMER',
                        staff_name: 'Staff Counter',
                        data: { name, phone, email, dob }
                    })
                });
                if (!response.ok) {
                    throw new Error(`Server Status ${response.status}: Kripya terminal me server (npm start) ko restart karein!`);
                }
                const data = await response.json();
                alert('🚨 ' + data.message);
                customerForm.reset();
                return;
            } catch (err) {
                console.error(err);
                alert(`⚠️ Error: ${err.message || 'Failed to submit entry.'}\n\nKripya terminal me Ctrl+C karke 'npm start' ko restart karein.`);
                return;
            }
        }

        // Use FormData to support file uploads
        const formData = new FormData();
        formData.append('name', name);
        formData.append('phone', phone);
        formData.append('email', email);
        formData.append('dob', dob);
        
        const aadharFile = document.getElementById('aadharPhoto').files[0];
        if (aadharFile) {
            formData.append('aadhar_photo', aadharFile);
        }

        try {
            // Save to database
            const response = await fetch(`${API_URL}/customers`, {
                method: 'POST',
                body: formData // No Content-Type header needed, browser sets multipart/form-data
            });

            if (!response.ok) throw new Error('Failed to save customer');
            const data = await response.json();
            
            // Re-fetch and update UI
            await fetchCustomers();
            
            // Reset form
            customerForm.reset();
            document.getElementById('name').focus();

            if (data.password) {
                if (confirm(`✅ Customer Added Successfully!\n\n📱 Phone: ${data.username}\n🔑 Secret 6-Digit PIN: ${data.password}\n\nDo you want to send login details to customer on WhatsApp?`)) {
                    sendCustomerCredentials(data.name || formData.get('name'), data.phone || formData.get('phone'), data.password);
                }
            }
        } catch (error) {
            console.error('Error adding customer:', error);
            alert('Failed to save customer record. Check console for details.');
        }
    });

    // Handle button clicks in customer table (using event delegation)
    customerList.addEventListener('click', async (e) => {
        // Delete Customer (Protected with PIN)
        if (e.target.classList.contains('delete-btn')) {
            const id = e.target.getAttribute('data-id');
            const pin = prompt('🔒 Is customer record ko delete karne ke liye Master Security PIN daalein:');
            
            if (pin === null) return; // User pressed Cancel
            if (!pin.trim()) {
                alert('⚠️ Security PIN daalna zaruri hai.');
                return;
            }

            try {
                const response = await fetch(`${API_URL}/customers/${id}`, {
                    method: 'DELETE',
                    headers: {
                        'x-delete-pin': pin.trim()
                    }
                });
                
                const data = await response.json();

                if (!response.ok) {
                    throw new Error(data.error || 'Failed to delete customer record.');
                }
                
                alert('✅ Record safaltapoorvak delete ho gaya.');
                await fetchCustomers();
            } catch (error) {
                console.error('Error deleting customer:', error);
                alert(`❌ ${error.message}`);
            }
        }
        
        // Send Credentials on WhatsApp
        if (e.target.classList.contains('send-cred-btn')) {
            const name = e.target.getAttribute('data-name');
            const phone = e.target.getAttribute('data-phone');
            const pin = e.target.getAttribute('data-pin');
            
            fetch(`${API_URL}/system/common-qr`).then(res => res.json()).then(sysData => {
                let host = window.location.host;
                if ((window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') && sysData.server_ip && sysData.server_ip !== 'localhost') {
                    host = `${sysData.server_ip}:${sysData.port || 3001}`;
                }
                const portalUrl = `${window.location.protocol}//${host}/portal.html`;
                const msg = `Namaste ${name} Ji,\nYour *LJS Jewellers* Customer Portal Login Details:\n\n📱 Username: ${phone}\n🔑 Secret PIN: ${pin}\n\nPortal Link: ${portalUrl}\n\nYou can scan our Counter QR Code or use the link above to log in & view your live Gehna & Byaaj ledger.\n\nThank you!`;
                let cleanNumber = (phone || '').replace(/[^0-9]/g, '');
                if (cleanNumber.length === 10) cleanNumber = '91' + cleanNumber;
                window.open(`https://wa.me/${cleanNumber}?text=${encodeURIComponent(msg)}`, '_blank');
            }).catch(err => console.error(err));
            return;
        }

        // Open QR Passbook Modal
        if (e.target.classList.contains('qr-pass-btn')) {
            const id = e.target.getAttribute('data-id');
            openQrPassModal(id);
            return;
        }

        // Open Card Receipt Modal
        if (e.target.classList.contains('card-receipt-btn')) {
            const id = e.target.getAttribute('data-id');
            const name = e.target.getAttribute('data-name');
            const phone = e.target.getAttribute('data-phone');
            
            document.getElementById('cardCustomerId').value = id;
            document.getElementById('cardCustomerName').textContent = name;
            document.getElementById('cardCustomerPhone').textContent = phone;
            document.getElementById('cardDate').valueAsDate = new Date();
            document.getElementById('cardDescription').value = '';
            document.getElementById('cardWeight').value = '';
            document.getElementById('cardAmount').value = '';
            
            cardReceiptModal.style.display = 'block';
            return;
        }
        
        // Open Add Pawn Modal
        if (e.target.classList.contains('pawn-btn')) {
            const id = e.target.getAttribute('data-id');
            pawnCustomerIdInput.value = id;
            addPawnModal.style.display = 'block';
            return;
        }
        
        // Customer Name or Open Khaata Button Click
        if (e.target.classList.contains('customer-name-link') || e.target.classList.contains('view-khaata-btn')) {
            const id = e.target.getAttribute('data-id');
            openCustomerKhaata(id);
            return;
        }
    });

    // Handle Search
    customerSearch.addEventListener('input', (e) => {
        const term = e.target.value.toLowerCase();
        filteredCustomers = customers.filter(c => c.name.toLowerCase().includes(term));
        renderCustomers();
    });

    // Close Modals
    closeAddPawn.onclick = () => addPawnModal.style.display = 'none';
    closeViewPawn.onclick = () => viewPawnModal.style.display = 'none';
    closePayment.onclick = () => paymentModal.style.display = 'none';
    closeCardReceipt.onclick = () => cardReceiptModal.style.display = 'none';
    const closeMeltModal = document.getElementById('closeMeltModal');
    const meltModal = document.getElementById('meltModal');
    const customerQrModal = document.getElementById('customerQrModal');
    const closeCustomerQr = document.getElementById('closeCustomerQr');
    const commonQrModal = document.getElementById('commonQrModal');
    const closeCommonQr = document.getElementById('closeCommonQr');
    if (closeMeltModal) closeMeltModal.onclick = () => meltModal.style.display = 'none';
    if (closeCustomerQr) closeCustomerQr.onclick = () => customerQrModal.style.display = 'none';
    if (closeCommonQr) closeCommonQr.onclick = () => commonQrModal.style.display = 'none';

    window.onclick = (event) => {
        if (event.target === addPawnModal) addPawnModal.style.display = 'none';
        if (event.target === viewPawnModal) viewPawnModal.style.display = 'none';
        if (event.target === paymentModal) paymentModal.style.display = 'none';
        if (event.target === cardReceiptModal) cardReceiptModal.style.display = 'none';
        if (meltModal && event.target === meltModal) meltModal.style.display = 'none';
        if (customerQrModal && event.target === customerQrModal) customerQrModal.style.display = 'none';
        if (commonQrModal && event.target === commonQrModal) commonQrModal.style.display = 'none';
        const quickKhaataModal = document.getElementById('quickKhaataModal');
        if (quickKhaataModal && event.target === quickKhaataModal) quickKhaataModal.style.display = 'none';
        const dailyRatesModalEl = document.getElementById('dailyRatesModal');
        if (dailyRatesModalEl && event.target === dailyRatesModalEl) dailyRatesModalEl.style.display = 'none';
        const shopStatusModalEl = document.getElementById('shopStatusModal');
        if (shopStatusModalEl && event.target === shopStatusModalEl) shopStatusModalEl.style.display = 'none';
    };

    const pawnIsUdhari = document.getElementById('pawnIsUdhari');
    const pawnItemDetailsGroup = document.getElementById('pawnItemDetailsGroup');
    const pawnDescription = document.getElementById('pawnDescription');
    const itemWeight = document.getElementById('itemWeight');

    if (pawnIsUdhari) {
        pawnIsUdhari.addEventListener('change', (e) => {
            if (e.target.checked) {
                pawnItemDetailsGroup.style.display = 'none';
                pawnDescription.value = 'Unsecured Udhari';
                itemWeight.removeAttribute('required');
            } else {
                pawnItemDetailsGroup.style.display = 'block';
                pawnDescription.value = '';
                itemWeight.setAttribute('required', 'required');
            }
        });
    }

    // Handle Add Pawn form submission
    addPawnForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const id = pawnCustomerIdInput.value;

        if (currentRole === 'staff') {
            try {
                const amount = document.getElementById('pawnAmount').value;
                const description = document.getElementById('pawnDescription').value;
                const item_weight_grams = document.getElementById('itemWeight').value;
                const item_metal_type = document.getElementById('itemMetalType').value;
                const interest_rate = document.getElementById('pawnInterestRate').value;
                const is_udhari = pawnIsUdhari ? pawnIsUdhari.checked : false;

                const response = await fetch(`${API_URL}/staff/submit`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        type: 'ADD_PAWN',
                        staff_name: 'Staff Counter',
                        data: { customer_id: id, amount, description, item_weight_grams, item_metal_type, interest_rate, is_udhari }
                    })
                });
                if (!response.ok) {
                    throw new Error(`Server Status ${response.status}: Kripya terminal me server (npm start) ko restart karein!`);
                }
                const data = await response.json();
                alert('🚨 ' + data.message);
                addPawnForm.reset();
                addPawnModal.style.display = 'none';
                return;
            } catch (err) {
                console.error(err);
                alert(`⚠️ Error: ${err.message || 'Failed to submit entry.'}\n\nKripya terminal me Ctrl+C karke 'npm start' ko restart karein.`);
                return;
            }
        }
        
        const formData = new FormData();
        formData.append('amount', document.getElementById('pawnAmount').value);
        formData.append('description', document.getElementById('pawnDescription').value);
        formData.append('item_weight_grams', document.getElementById('itemWeight').value);
        formData.append('item_metal_type', document.getElementById('itemMetalType').value);
        formData.append('interest_rate', document.getElementById('pawnInterestRate').value);
        const showOnPortalCheck = document.getElementById('pawnShowOnPortal');
        formData.append('is_portal_visible', (showOnPortalCheck && !showOnPortalCheck.checked) ? 0 : 1);
        const pawnLockerInput = document.getElementById('pawnLockerLocation');
        if (pawnLockerInput && pawnLockerInput.value) {
            formData.append('locker_location', pawnLockerInput.value.trim());
        }

        const itemFile = document.getElementById('itemPhoto').files[0];
        if (itemFile) {
            formData.append('item_photo', itemFile);
        }

        try {
            const response = await fetch(`${API_URL}/customers/${id}/pawn`, {
                method: 'POST',
                body: formData
            });

            if (!response.ok) throw new Error('Failed to save pawn receipt');
            
            addPawnForm.reset();
            const showOnPortalEl = document.getElementById('pawnShowOnPortal');
            if (showOnPortalEl) showOnPortalEl.checked = true;
            document.getElementById('pawnInterestRate').value = "2"; // reset default
            document.getElementById('itemWeight').value = "";
            addPawnModal.style.display = 'none';
            alert('Receipt saved successfully!');
            fetchDashboard(); // Update Dashboard stats
            if (currentKhaataCustomer && String(currentKhaataCustomer.id) === String(id)) {
                fetchPawns(id);
            }
        } catch (error) {
            console.error('Error adding pawn:', error);
            alert('Failed to save receipt.');
        }
    });

    // Handle Card Receipt Save & Print
    savePrintCardBtn.addEventListener('click', async () => {
        const id = document.getElementById('cardCustomerId').value;
        const amount = document.getElementById('cardAmount').value;
        const description = document.getElementById('cardDescription').value;
        const interest_rate = document.getElementById('cardRate').value;
        const item_weight_grams = document.getElementById('cardWeight').value;
        const item_metal_type = document.getElementById('cardMetal').value;
        const date_added = document.getElementById('cardDate').value;

        if (!amount || !description || !date_added) {
            alert('Please fill the required fields (Date, Description, Amount).');
            return;
        }

        const formData = new FormData();
        formData.append('amount', amount);
        formData.append('description', description);
        formData.append('interest_rate', interest_rate);
        formData.append('item_weight_grams', item_weight_grams);
        formData.append('item_metal_type', item_metal_type);

        const cardLockerInput = document.getElementById('cardLockerLocation');
        if (cardLockerInput && cardLockerInput.value) {
            formData.append('locker_location', cardLockerInput.value.trim());
        }

        try {
            const response = await fetch(`${API_URL}/customers/${id}/pawn`, {
                method: 'POST',
                body: formData
            });

            if (!response.ok) throw new Error('Failed to save pawn receipt');
            
            // Print the card specifically
            document.body.classList.add('printing-card');
            window.print();
            document.body.classList.remove('printing-card');
            
            cardReceiptForm.reset();
            document.getElementById('cardRate').value = "2";
            cardReceiptModal.style.display = 'none';
            fetchDashboard(); // Update Dashboard stats
            if (currentKhaataCustomer && String(currentKhaataCustomer.id) === String(id)) {
                fetchPawns(id);
            }
        } catch (error) {
            console.error('Error adding pawn via card:', error);
            alert('Failed to save receipt.');
        }
    });

    let currentKhaataCustomer = null;
    let currentKhaataPawns = [];

    // Helper to send customer credentials on WhatsApp
    function sendCustomerCredentials(name, phone, pin) {
        fetch(`${API_URL}/system/common-qr`).then(res => res.json()).then(sysData => {
            let host = window.location.host;
            if ((window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') && sysData.server_ip && sysData.server_ip !== 'localhost') {
                host = `${sysData.server_ip}:${sysData.port || 3001}`;
            }
            const portalUrl = `${window.location.protocol}//${host}/portal.html`;
            const msg = `Namaste ${name} Ji,\nYour *LJS Jewellers* Customer Portal Login Details:\n\n📱 Username: ${phone}\n🔑 Secret PIN: ${pin}\n\nPortal Link: ${portalUrl}\n\nYou can scan our Counter QR Code or use the link above to log in & view your live Gehna & Byaaj ledger.\n\nThank you!`;
            let cleanNumber = (phone || '').replace(/[^0-9]/g, '');
            if (cleanNumber.length === 10) cleanNumber = '91' + cleanNumber;
            window.open(`https://wa.me/${cleanNumber}?text=${encodeURIComponent(msg)}`, '_blank');
        }).catch(err => console.error(err));
    }

    // Open Customer Khaata Full Page View
    function openCustomerKhaata(customerId) {
        const customer = customers.find(c => c.id == customerId);
        if (!customer) return;

        currentKhaataCustomer = customer;

        // Switch to full-page Khaata View
        hideAllViews();
        if (khaataView) khaataView.style.display = 'block';
        if (navKhaataBtn) {
            navKhaataBtn.classList.add('active-tab');
            scrollTabIntoView(navKhaataBtn);
        }
        setMobileBottomNavActive('khaata');

        // Show Khaata Content Area
        const noCustState = document.getElementById('khaataNoCustomerState');
        const custContentArea = document.getElementById('khaataContentArea');

        if (noCustState) noCustState.style.display = 'none';
        if (custContentArea) custContentArea.style.display = 'block';

        // Populate full customer header info
        const fullCustName = document.getElementById('fullKhaataCustomerName');
        const fullCustDetails = document.getElementById('fullKhaataCustomerDetails');
        const fullPinBadge = document.getElementById('fullKhaataLoginPinBadge');
        const fullKalamSearch = document.getElementById('fullKalamSearchInput');

        if (fullCustName) fullCustName.textContent = customer.name;
        if (fullCustDetails) fullCustDetails.textContent = `Phone: ${customer.phone || 'N/A'} | Email: ${customer.email || 'N/A'} | D.O.B: ${formatDate(customer.dob)}`;
        const score = customer.credit_score || 700;
        const scoreBadge = getScoreBadgeHtml(score);
        if (fullPinBadge) {
            const isTrustedPay = (window.onlinePaySettings && Array.isArray(window.onlinePaySettings.trusted_customer_ids))
                ? window.onlinePaySettings.trusted_customer_ids.includes(Number(customer.id))
                : false;
            const globalMode = (window.onlinePaySettings && window.onlinePaySettings.mode) || 'off';
            const payToggleLabel = isTrustedPay ? '📲 Online Pay: ON' : '🔒 Online Pay: OFF';
            const payToggleBg = isTrustedPay ? '#dcfce7' : '#fef2f2';
            const payToggleCol = isTrustedPay ? '#15803d' : '#b91c1c';
            const payToggleBorder = isTrustedPay ? '#86efac' : '#fecaca';

            const pSettings = window.portalAccessSettings || { mode: 'all', allowed_customer_ids: [], blocked_customer_ids: [] };
            const cidNum = Number(customer.id);
            let isPortalCustOn = true;
            if (pSettings.mode === 'selected') {
                isPortalCustOn = Array.isArray(pSettings.allowed_customer_ids) && pSettings.allowed_customer_ids.includes(cidNum);
            } else if (pSettings.mode === 'off') {
                isPortalCustOn = Array.isArray(pSettings.allowed_customer_ids) && pSettings.allowed_customer_ids.includes(cidNum);
            } else {
                isPortalCustOn = !(Array.isArray(pSettings.blocked_customer_ids) && pSettings.blocked_customer_ids.includes(cidNum)) && customer.portal_active !== 0;
            }
            const portalToggleLabel = isPortalCustOn ? '🔓 Portal: ON' : '🔒 Portal: OFF';
            const portalToggleBg = isPortalCustOn ? '#e0f2fe' : '#fef2f2';
            const portalToggleCol = isPortalCustOn ? '#0369a1' : '#b91c1c';
            const portalToggleBorder = isPortalCustOn ? '#7dd3fc' : '#fecaca';

            fullPinBadge.innerHTML = `<span class="badge" style="background:#e0f2fe; color:#0369a1; font-weight:700; font-family:sans-serif; font-size:0.8rem;">🔒 PIN Encrypted</span> &nbsp;<button id="resetCustomerPinBtn" class="btn-action" style="background:#fffbeb; color:#b45309; border:1px solid #fef3c7; font-weight:800; padding:0.25rem 0.6rem; border-radius:4px; cursor:pointer;" title="Reset Secret 6-Digit PIN">🔑 Reset PIN</button> &nbsp;<button id="toggleCustOnlinePayBtn" class="btn-action" style="background:${payToggleBg}; color:${payToggleCol}; border:1px solid ${payToggleBorder}; font-weight:800; padding:0.25rem 0.65rem; border-radius:6px; cursor:pointer;" title="Allow or block direct Online QR Payment for this customer (${globalMode === 'off' ? 'Note: Global mode is OFF' : 'Active in Trusted/All mode'})">${payToggleLabel}</button> &nbsp;<button id="toggleCustPortalAccessBtn" class="btn-action" style="background:${portalToggleBg}; color:${portalToggleCol}; border:1px solid ${portalToggleBorder}; font-weight:800; padding:0.25rem 0.65rem; border-radius:6px; cursor:pointer;" title="Allow or block Customer Portal login for this customer">${portalToggleLabel}</button> &nbsp;&nbsp; ${scoreBadge}`;
            const resetBtn = document.getElementById('resetCustomerPinBtn');
            if (resetBtn) {
                resetBtn.onclick = async () => {
                    if (!confirm(`Generate a new Secret 6-Digit PIN for ${customer.name}?`)) return;
                    try {
                        const res = await fetch(`${API_URL}/customers/${customer.id}/reset-pin`, { method: 'POST' });
                        const resData = await res.json();
                        if (res.ok && resData.newPin) {
                            alert(`✅ New PIN for ${customer.name}: ${resData.newPin}`);
                            sendCustomerCredentials(customer.name, customer.phone, resData.newPin);
                        } else {
                            alert(resData.error || 'Failed to reset PIN.');
                        }
                    } catch (e) {
                        alert('Error resetting PIN.');
                    }
                };
            }
            const togglePayBtn = document.getElementById('toggleCustOnlinePayBtn');
            if (togglePayBtn) {
                togglePayBtn.onclick = async () => {
                    const currentlyOn = (window.onlinePaySettings && Array.isArray(window.onlinePaySettings.trusted_customer_ids))
                        ? window.onlinePaySettings.trusted_customer_ids.includes(Number(customer.id))
                        : false;
                    const wantAllow = !currentlyOn;
                    togglePayBtn.disabled = true;
                    togglePayBtn.textContent = '⏳ Saving...';
                    try {
                        const res = await fetch(`${API_URL}/customers/${customer.id}/online-pay`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ allowed: wantAllow })
                        });
                        const resData = await res.json();
                        if (!res.ok || !resData.success) throw new Error(resData.error || 'Failed');
                        window.onlinePaySettings = resData.settings;
                        if (typeof renderOnlinePayHeaderPill === 'function') renderOnlinePayHeaderPill();
                        togglePayBtn.style.background = wantAllow ? '#dcfce7' : '#fef2f2';
                        togglePayBtn.style.color = wantAllow ? '#15803d' : '#b91c1c';
                        togglePayBtn.style.borderColor = wantAllow ? '#86efac' : '#fecaca';
                        togglePayBtn.textContent = wantAllow ? '📲 Online Pay: ON' : '🔒 Online Pay: OFF';
                        if (wantAllow && resData.settings.mode === 'off') {
                            if (confirm(`✅ ${customer.name} ko Online Pay list mein add kar diya gaya hai!\n\nAbhi Global Mode "🔴 OFF (Sabke Liye Band)" par hai. Kya aap Global Mode ko "🟡 Trusted Customers Only" par ON karna chahte hain taaki ${customer.name} online pay kar sakein?`)) {
                                const mRes = await fetch('/api/online-pay-settings', {
                                    method: 'POST',
                                    headers: { 'Content-Type': 'application/json' },
                                    body: JSON.stringify({ mode: 'trusted' })
                                });
                                const mData = await mRes.json();
                                if (mRes.ok && mData.success) {
                                    window.onlinePaySettings = mData.settings;
                                    if (typeof renderOnlinePayHeaderPill === 'function') renderOnlinePayHeaderPill();
                                }
                            }
                        }
                    } catch (err) {
                        alert('❌ Failed to update customer online pay access.');
                    } finally {
                        togglePayBtn.disabled = false;
                    }
                };
            }
            const togglePortalBtn = document.getElementById('toggleCustPortalAccessBtn');
            if (togglePortalBtn) {
                togglePortalBtn.onclick = async () => {
                    const ps = window.portalAccessSettings || { mode: 'all', allowed_customer_ids: [], blocked_customer_ids: [] };
                    const cidNum = Number(customer.id);
                    const currentlyOn = (ps.mode === 'selected' || ps.mode === 'off')
                        ? (Array.isArray(ps.allowed_customer_ids) && ps.allowed_customer_ids.includes(cidNum))
                        : (!(Array.isArray(ps.blocked_customer_ids) && ps.blocked_customer_ids.includes(cidNum)) && customer.portal_active !== 0);
                    const wantAllow = !currentlyOn;
                    togglePortalBtn.disabled = true;
                    togglePortalBtn.textContent = '⏳ Saving...';
                    try {
                        const res = await fetch(`${API_URL}/customers/${customer.id}/portal-access`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ allowed: wantAllow })
                        });
                        const resData = await res.json();
                        if (!res.ok || !resData.success) throw new Error(resData.error || 'Failed');
                        customer.portal_active = wantAllow ? 1 : 0;
                        window.portalAccessSettings = resData.settings;
                        if (typeof renderPortalAccessHeaderPill === 'function') renderPortalAccessHeaderPill();
                        togglePortalBtn.style.background = wantAllow ? '#e0f2fe' : '#fef2f2';
                        togglePortalBtn.style.color = wantAllow ? '#0369a1' : '#b91c1c';
                        togglePortalBtn.style.borderColor = wantAllow ? '#7dd3fc' : '#fecaca';
                        togglePortalBtn.textContent = wantAllow ? '🔓 Portal: ON' : '🔒 Portal: OFF';
                        if (wantAllow && resData.settings.mode === 'off') {
                            if (confirm(`✅ ${customer.name} ko Portal Allowed list mein add kar diya gaya hai!\n\nAbhi Global Mode "🔴 Portal OFF (Sabke Liye Band)" par hai. Kya aap Global Mode ko "🟡 Sirf Selected Customers" par ON karna chahte hain taaki ${customer.name} portal khol sakein?`)) {
                                const mRes = await fetch('/api/portal-access-settings', {
                                    method: 'POST',
                                    headers: { 'Content-Type': 'application/json' },
                                    body: JSON.stringify({ mode: 'selected' })
                                });
                                const mData = await mRes.json();
                                if (mRes.ok && mData.success) {
                                    window.portalAccessSettings = mData.settings;
                                    if (typeof renderPortalAccessHeaderPill === 'function') renderPortalAccessHeaderPill();
                                }
                            }
                        }
                    } catch (err) {
                        alert('❌ Failed to update customer portal access.');
                    } finally {
                        togglePortalBtn.disabled = false;
                    }
                };
            }
        }
        if (fullKalamSearch) fullKalamSearch.value = '';

        window.scrollTo({ top: 0, behavior: 'smooth' });
        fetchPawns(customerId);
    }

    // Full-Page Action Toolbar Event Listeners
    const fullKhaataAddPawnBtn = document.getElementById('fullKhaataAddPawnBtn');
    const fullKhaataQrBtn = document.getElementById('fullKhaataQrBtn');
    const fullKhaataCardBtn = document.getElementById('fullKhaataCardBtn');
    const fullKhaataWhatsappBtn = document.getElementById('fullKhaataWhatsappBtn');
    const backToDashBtn = document.getElementById('backToDashBtn');

    if (fullKhaataAddPawnBtn) {
        fullKhaataAddPawnBtn.onclick = () => {
            if (!currentKhaataCustomer) return;
            pawnCustomerIdInput.value = currentKhaataCustomer.id;
            addPawnModal.style.display = 'block';
        };
    }

    if (fullKhaataQrBtn) {
        fullKhaataQrBtn.onclick = () => {
            if (!currentKhaataCustomer) return;
            openQrPassModal(currentKhaataCustomer.id);
        };
    }

    if (fullKhaataCardBtn) {
        fullKhaataCardBtn.onclick = () => {
            if (!currentKhaataCustomer) return;
            document.getElementById('cardCustomerId').value = currentKhaataCustomer.id;
            document.getElementById('cardCustomerName').textContent = currentKhaataCustomer.name;
            document.getElementById('cardCustomerPhone').textContent = currentKhaataCustomer.phone || '';
            document.getElementById('cardDate').valueAsDate = new Date();
            document.getElementById('cardDescription').value = '';
            document.getElementById('cardWeight').value = '';
            document.getElementById('cardAmount').value = '';
            cardReceiptModal.style.display = 'block';
        };
    }

    if (fullKhaataWhatsappBtn) {
        fullKhaataWhatsappBtn.onclick = async () => {
            if (!currentKhaataCustomer) return;
            if (confirm(`Send Login Details to ${currentKhaataCustomer.name} on WhatsApp?\n\n(Note: PIN is encrypted for security. Click OK to reset & send a fresh 6-digit PIN on WhatsApp, or CANCEL to close)`)) {
                try {
                    const res = await fetch(`${API_URL}/customers/${currentKhaataCustomer.id}/reset-pin`, { method: 'POST' });
                    const resData = await res.json();
                    if (res.ok && resData.newPin) {
                        sendCustomerCredentials(currentKhaataCustomer.name, currentKhaataCustomer.phone, resData.newPin);
                    } else {
                        alert('Failed to generate PIN.');
                    }
                } catch (e) {
                    alert('Error generating PIN.');
                }
            }
        };
    }

    if (backToDashBtn) {
        backToDashBtn.onclick = () => {
            if (navDashboardBtn) navDashboardBtn.click();
        };
    }

    // Full-Page Kalam Search Filter listener inside Khaata View
    const fullKalamSearchInput = document.getElementById('fullKalamSearchInput');
    if (fullKalamSearchInput) {
        fullKalamSearchInput.oninput = (e) => {
            const term = e.target.value.toLowerCase().trim();
            if (!term) {
                renderPawnList(currentKhaataPawns, currentKhaataCustomer ? currentKhaataCustomer.id : null);
            } else {
                const filtered = currentKhaataPawns.filter(p => 
                    (p.description || '').toLowerCase().includes(term) ||
                    (p.amount || '').toString().includes(term) ||
                    (p.item_weight_grams || '').toString().includes(term) ||
                    (p.item_metal_type || '').toLowerCase().includes(term)
                );
                renderPawnList(filtered, currentKhaataCustomer ? currentKhaataCustomer.id : null);
            }
        };
    }

    // Top Search Bar inside Khaata View Banner
    const khaataCustomerSearch = document.getElementById('khaataCustomerSearch');
    const khaataCustomerDropdown = document.getElementById('khaataCustomerDropdown');

    if (khaataCustomerSearch && khaataCustomerDropdown) {
        khaataCustomerSearch.oninput = (e) => {
            const term = e.target.value.toLowerCase().trim();
            if (!term) {
                khaataCustomerDropdown.style.display = 'none';
                return;
            }
            const matching = customers.filter(c => c.name.toLowerCase().includes(term) || (c.phone || '').includes(term));
            if (matching.length === 0) {
                khaataCustomerDropdown.innerHTML = '<div style="padding: 0.75rem 1rem; color: var(--text-muted); font-size: 0.88rem;">No customer found</div>';
            } else {
                khaataCustomerDropdown.innerHTML = matching.map(c => `
                    <div class="khaata-search-item" data-id="${c.id}" style="padding: 0.65rem 1rem; border-bottom: 1px solid #f1f5f9; cursor: pointer; display: flex; justify-content: space-between; align-items: center;">
                        <div>
                            <strong style="color: var(--navy-header); font-size: 0.92rem;">${escapeHtml(c.name)}</strong>
                            <div style="font-size: 0.8rem; color: var(--text-muted);">📱 ${escapeHtml(c.phone)}</div>
                        </div>
                        <span style="font-size: 0.8rem; color: var(--accent-blue); font-weight: 700;">Open ➔</span>
                    </div>
                `).join('');
            }
            khaataCustomerDropdown.style.display = 'block';
        };

        khaataCustomerDropdown.onclick = (e) => {
            const item = e.target.closest('.khaata-search-item');
            if (item) {
                const id = item.getAttribute('data-id');
                khaataCustomerDropdown.style.display = 'none';
                khaataCustomerSearch.value = '';
                openCustomerKhaata(id);
            }
        };

        document.addEventListener('click', (e) => {
            if (!khaataCustomerSearch.contains(e.target) && !khaataCustomerDropdown.contains(e.target)) {
                khaataCustomerDropdown.style.display = 'none';
            }
        });
    }

    // Fetch and display pawns for a customer
    async function fetchPawns(customerId) {
        try {
            pawnList.innerHTML = '<tr><td colspan="8">Loading...</td></tr>';
            pawnEmptyState.style.display = 'none';
            pawnTable.parentElement.style.display = 'block';
            
            const response = await fetch(`${API_URL}/customers/${customerId}/pawn`);
            const data = await response.json();
            currentKhaataPawns = data.pawn_records || [];
            
            renderPawnList(currentKhaataPawns, customerId);
        } catch (error) {
            console.error('Error fetching pawns:', error);
            pawnList.innerHTML = '<tr><td colspan="8" style="color:red">Error loading data</td></tr>';
        }
    }

    function renderPawnList(pawns, customerId) {
        const totalKalamEl = document.getElementById('khaataTotalKalam') || document.getElementById('fullKhaataTotalKalam');
        const totalBakiEl = document.getElementById('khaataTotalBaki') || document.getElementById('fullKhaataTotalBaki');
        const fullTotalKalam = document.getElementById('fullKhaataTotalKalam');
        const fullTotalBaki = document.getElementById('fullKhaataTotalBaki');

        let grandTotalBaki = 0;
        let activeKalamCount = 0;

        if (pawns.length === 0) {
            pawnEmptyState.style.display = 'block';
            pawnTable.parentElement.style.display = 'none';
            if (totalKalamEl) totalKalamEl.textContent = '0';
            if (totalBakiEl) totalBakiEl.textContent = '₹0';
            if (fullTotalKalam) fullTotalKalam.textContent = '0';
            if (fullTotalBaki) fullTotalBaki.textContent = '₹0';
        } else {
            pawnEmptyState.style.display = 'none';
            pawnTable.parentElement.style.display = 'block';

            pawnList.innerHTML = pawns.map(p => {
                const interest = calculateInterest(p.amount, p.interest_rate, p.date_added, p.status, p.release_date);
                let totalJama = parseFloat(p.total_jama) || 0;
                const principalAmt = parseFloat(p.amount) || 0;
                
                // Baki = (Principal + Interest) - Total Jama
                let baki = Math.max(0, (principalAmt + interest) - totalJama);
                if (p.status === 'Released' || principalAmt <= 0) {
                    totalJama = principalAmt + interest;
                    baki = 0;
                }

                if (p.status === 'Active') {
                    grandTotalBaki += baki;
                    activeKalamCount++;
                }
                
                // Calculate Days Passed
                const startDate = new Date(p.date_added);
                const endDate = p.status === 'Released' && p.release_date ? new Date(p.release_date) : new Date();
                const diffDays = Math.ceil(Math.abs(endDate - startDate) / (1000 * 60 * 60 * 24));

                const statusColor = p.status === 'Active' ? 'var(--gold-primary)' : (p.status === 'Melted' ? '#ef4444' : (p.status === 'Renewed' ? '#3b82f6' : '#4CAF50'));
                
                const isPortalVisible = !(p.is_portal_visible === 0 || p.is_portal_visible === false || p.is_portal_visible === '0');

                let actionMenuItems = '';
                if (p.status === 'Active') {
                    actionMenuItems += `
                        <button class="dropdown-item release-pawn-btn" data-id="${p.id}" data-customer="${customerId}">
                            <span>🟢</span> Release Gehna
                        </button>
                        <button class="dropdown-item renew-pawn-btn" data-id="${p.id}" data-customer="${customerId}" data-principal="${p.amount}" data-desc="${escapeHtml(p.description)}" data-rate="${p.interest_rate || 2}" data-days="${diffDays}" data-date="${p.date_added}" data-interest="${interest.toFixed(0)}" data-jama="${totalJama}" data-baki="${baki.toFixed(0)}" data-locker="${escapeHtml(p.locker_location || 'Safe Vault')}">
                            <span>🔄</span> Renew / Byaaj Closing
                        </button>
                        <button class="dropdown-item pay-btn" data-id="${p.id}">
                            <span>💰</span> Collect Payment
                        </button>
                        <button class="dropdown-item melt-pawn-btn" data-id="${p.id}" data-customer="${customerId}">
                            <span>🔥</span> Melt Gehna
                        </button>
                        <div class="dropdown-divider"></div>
                    `;
                }

                actionMenuItems += `
                    <button class="dropdown-item" onclick="togglePawnPortalVisibility(${p.id}, ${isPortalVisible ? 0 : 1}, ${customerId})">
                        <span>${isPortalVisible ? '🙈' : '👁️'}</span> ${isPortalVisible ? 'Hide from Portal (Confidential)' : 'Show on Customer Portal'}
                    </button>
                    <button class="dropdown-item whatsapp-pawn-btn" data-amount="${p.amount}" data-desc="${escapeHtml(p.description)}" data-date="${p.date_added}" data-jama="${totalJama.toFixed(0)}" data-interest="${interest.toFixed(0)}" data-baki="${baki.toFixed(0)}">
                        <span>💬</span> WhatsApp Bill
                    </button>
                    <button class="dropdown-item email-pawn-btn" data-id="${p.id}" data-customer="${customerId}">
                        <span>📧</span> Email Receipt
                    </button>
                    <button class="dropdown-item print-pawn-btn" data-customer="${escapeHtml(currentKhaataCustomer ? currentKhaataCustomer.name : '')}" data-phone="" data-amount="${p.amount}" data-desc="${escapeHtml(p.description)}" data-date="${p.date_added}" data-rate="${p.interest_rate || 0}">
                        <span>🖨️</span> Print Receipt
                    </button>
                `;

                const actionDropdownHtml = `
                    <div class="action-dropdown-wrap">
                        <button class="action-dots-btn" title="Actions" onclick="toggleRowDropdown(event, this)">⋮</button>
                        <div class="action-dropdown-menu">
                            ${actionMenuItems}
                        </div>
                    </div>
                `;

                let photoHtml = p.item_photo ? `<br><a href="${p.item_photo}" target="_blank"><img src="${p.item_photo}" style="width:50px;height:50px;object-fit:cover;border-radius:8px;margin-top:8px;border: 1px solid var(--gold-primary);"></a>` : '';

                let badgeHtml = '';
                if (p.is_udhari == 1) badgeHtml = `<br><span class="badge" style="background:#e0f2fe; color:#0284c7; margin-top:5px; border: 1px solid #38bdf8;">Unsecured Udhari</span>`;

                // Risk calculation for UI
                const rateToUse = /silver/i.test(p.item_metal_type || 'Gold') ? window.currentSilverRate : window.currentGoldRate;
                const marketValue = (parseFloat(p.item_weight_grams) || 0) * (rateToUse || 0);
                let riskHtml = '';
                if (p.status !== 'Released' && p.status !== 'Melted' && p.is_udhari != 1 && marketValue > 0 && baki > marketValue) {
                    riskHtml = `<br><span style="color: #ff4a4a; font-weight: bold; background: rgba(255,0,0,0.1); padding: 2px 6px; border-radius: 4px; font-size: 0.8rem;">⚠️ Risk (Value: ₹${Math.round(marketValue).toLocaleString('en-IN')})</span>`;
                }
                
                const detailsStr = p.is_udhari == 1 ? `Rate: ${p.interest_rate || 0}% / month` : `Rate: ${p.interest_rate || 0}% / month<br>Weight: ${p.item_weight_grams || 0}g (${p.item_metal_type || 'Gold'})`;
                const lockerStr = p.locker_location || 'Safe Vault';

                const portalBtnHtml = `
                    <button type="button" 
                        onclick="togglePawnPortalVisibility(${p.id}, ${isPortalVisible ? 0 : 1}, ${customerId})"
                        title="${isPortalVisible ? 'Currently VISIBLE to customer on portal. Click to hide (make confidential)' : 'Currently HIDDEN from customer on portal. Click to make visible'}"
                        style="cursor: pointer; border: 1px solid ${isPortalVisible ? '#86efac' : '#cbd5e1'}; background: ${isPortalVisible ? '#ecfdf5' : '#f8fafc'}; color: ${isPortalVisible ? '#166534' : '#64748b'}; font-weight: 700; padding: 4px 8px; border-radius: 6px; display: inline-flex; align-items: center; gap: 4px; font-size: 0.78rem; transition: all 0.2s ease; white-space: nowrap;">
                        ${isPortalVisible ? '👁️ Visible' : '🙈 Hidden'}
                    </button>
                `;

                return `
                <tr style="background: rgba(0,0,0,0.02);">
                    <td style="vertical-align: top;">${formatDate(p.date_added)}<br><small style="color: var(--gold-primary); font-weight: bold;">${diffDays} Din</small></td>
                    <td style="vertical-align: top;"><strong>${escapeHtml(p.description)}</strong>${badgeHtml}${photoHtml}<br><small style="color:var(--text-secondary)">${detailsStr}</small></td>
                    <td style="vertical-align: top;"><span class="badge" style="background:#f1f5f9; color:#334155; border:1px solid #cbd5e1; font-weight:bold;">🔐 ${escapeHtml(lockerStr)}</span></td>
                    <td style="vertical-align: top; color: var(--gold-primary); font-weight: bold; font-size: 1.1rem;">₹${p.amount}</td>
                    <td style="vertical-align: top; color: #ff9800; font-weight: bold;">₹${interest.toFixed(0)}</td>
                    <td style="vertical-align: top; color: #4CAF50; font-weight: bold;">₹${totalJama}</td>
                    <td style="vertical-align: top; color: #ff4a4a; font-weight: bold; font-size: 1.2rem;">₹${baki.toFixed(0)}${riskHtml}</td>
                    <td style="vertical-align: top;">${portalBtnHtml}</td>
                    <td style="vertical-align: top;"><span class="badge" style="background: ${statusColor}20; color: ${statusColor};">${p.status || 'Active'}</span></td>
                    <td style="vertical-align: top; text-align: center;">
                        ${actionDropdownHtml}
                    </td>
                </tr>
            `}).join('');

            if (totalKalamEl) totalKalamEl.textContent = activeKalamCount;
            if (totalBakiEl) totalBakiEl.textContent = `₹${Math.round(grandTotalBaki).toLocaleString('en-IN')}`;
            if (fullTotalKalam) fullTotalKalam.textContent = activeKalamCount;
            if (fullTotalBaki) fullTotalBaki.textContent = `₹${Math.round(grandTotalBaki).toLocaleString('en-IN')}`;
        }
    }

    // Toggle pawn portal visibility (Admin single-click privacy control)
    window.togglePawnPortalVisibility = async function(pawnId, newVisibility, customerId) {
        try {
            const response = await fetch(`${API_URL}/pawns/${pawnId}/portal-visibility`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ is_portal_visible: newVisibility })
            });
            if (!response.ok) {
                const errData = await response.json().catch(() => ({}));
                throw new Error(errData.error || 'Failed to update visibility');
            }

            // Update in-memory pawn array immediately
            if (Array.isArray(currentKhaataPawns)) {
                const item = currentKhaataPawns.find(p => p.id == pawnId);
                if (item) {
                    item.is_portal_visible = newVisibility;
                }
                renderPawnList(currentKhaataPawns, customerId);
            } else if (customerId) {
                fetchPawns(customerId);
            }
        } catch (err) {
            console.error('Error toggling pawn portal visibility:', err);
            alert('⚠️ Could not update portal visibility: ' + err.message);
        }
    };

    // Toggle 3-dots dropdown function
    window.toggleRowDropdown = function(event, btn) {
        event.stopPropagation();
        const dropdownMenu = btn.nextElementSibling;
        const isAlreadyOpen = dropdownMenu.classList.contains('show');
        
        document.querySelectorAll('.action-dropdown-menu.show').forEach(menu => {
            menu.classList.remove('show');
        });
        
        if (!isAlreadyOpen) {
            dropdownMenu.classList.add('show');
        }
    };

    // Close dropdowns when clicking outside
    document.addEventListener('click', (e) => {
        if (!e.target.closest('.action-dropdown-wrap')) {
            document.querySelectorAll('.action-dropdown-menu.show').forEach(menu => {
                menu.classList.remove('show');
            });
        }
    });

    // Handle pawn release & email
    pawnList.addEventListener('click', async (e) => {
        // Auto-close dropdown when clicking an action item
        const dropdownItem = e.target.closest('.dropdown-item');
        if (dropdownItem) {
            const menu = dropdownItem.closest('.action-dropdown-menu');
            if (menu) menu.classList.remove('show');
        }

        // Release Pawn
        const releaseBtn = e.target.closest('.release-pawn-btn');
        if (releaseBtn) {
            const pawnId = releaseBtn.getAttribute('data-id');
            const customerId = releaseBtn.getAttribute('data-customer');
            
            if (confirm('Are you sure you want to mark this gehna as released/returned?')) {
                try {
                    const response = await fetch(`${API_URL}/customers/${customerId}/pawn/${pawnId}/release`, {
                        method: 'PUT'
                    });
                    if (!response.ok) throw new Error('Failed to release');
                    
                    fetchPawns(customerId); // refresh the list
                    fetchDashboard();

                } catch (error) {
                    console.error('Error releasing pawn:', error);
                    alert('Failed to release pawn record.');
                }
            }
        }
        
        // Melt Pawn Action
        const meltBtn = e.target.closest('.melt-pawn-btn');
        if (meltBtn) {
            const pawnId = meltBtn.getAttribute('data-id');
            const customerId = meltBtn.getAttribute('data-customer');
            document.getElementById('meltPawnId').value = pawnId;
            document.getElementById('meltCustomerId').value = customerId;
            document.getElementById('meltPureWeight').value = "";
            document.getElementById('meltNotes').value = "";
            meltModal.style.display = 'block';
        }

        // Renew Pawn Action (Byaaj Closing)
        const renewBtn = e.target.closest('.renew-pawn-btn');
        if (renewBtn) {
            const pawnId = renewBtn.getAttribute('data-id');
            const customerId = renewBtn.getAttribute('data-customer');
            const oldPrincipal = parseFloat(renewBtn.getAttribute('data-principal')) || 0;
            const oldInterest = parseFloat(renewBtn.getAttribute('data-interest')) || 0;
            const oldJama = parseFloat(renewBtn.getAttribute('data-jama')) || 0;
            const oldBaki = parseFloat(renewBtn.getAttribute('data-baki')) || 0;
            const oldDesc = renewBtn.getAttribute('data-desc') || '';
            const oldDays = renewBtn.getAttribute('data-days') || '';
            const oldRate = renewBtn.getAttribute('data-rate') || '2';
            const oldLocker = renewBtn.getAttribute('data-locker') || 'Safe Vault';

            // Calculate unpaid interest & net remaining principal
            const unpaidInterest = Math.max(0, oldInterest - oldJama);
            const extraPrincipalPaid = Math.max(0, oldJama - oldInterest);
            const netPrincipal = Math.max(0, oldPrincipal - extraPrincipalPaid);

            document.getElementById('renewPawnId').value = pawnId;
            document.getElementById('renewCustomerId').value = customerId;
            document.getElementById('renewOldDesc').textContent = oldDesc;
            document.getElementById('renewOldPrincipal').textContent = `₹${oldPrincipal.toLocaleString('en-IN')}`;
            document.getElementById('renewOldInterest').textContent = `₹${Math.round(oldInterest).toLocaleString('en-IN')}`;
            if (document.getElementById('renewOldJama')) document.getElementById('renewOldJama').textContent = `₹${Math.round(oldJama).toLocaleString('en-IN')}`;
            if (document.getElementById('renewOldBaki')) document.getElementById('renewOldBaki').textContent = `₹${Math.round(oldBaki).toLocaleString('en-IN')}`;
            document.getElementById('renewOldDays').textContent = `${oldDays} Days`;

            const renewFormEl = document.getElementById('renewPawnForm');
            if (renewFormEl) renewFormEl.dataset.basePrincipal = netPrincipal;

            document.getElementById('renewInterestCollected').value = Math.round(unpaidInterest);
            document.getElementById('renewPrincipalAdjustType').value = 'NONE';
            document.getElementById('renewAdjustAmount').value = 0;
            document.getElementById('renewNewPrincipalDisplay').textContent = `₹${Math.round(netPrincipal).toLocaleString('en-IN')}`;
            document.getElementById('renewInterestRate').value = oldRate;
            document.getElementById('renewLockerLocation').value = oldLocker;
            document.getElementById('renewNotes').value = `Byaaj Closing for ${oldDays} Days`;

            const renewModal = document.getElementById('renewPawnModal');
            if (renewModal) renewModal.style.display = 'block';
        }
        
        // Email Receipt
        const emailBtn = e.target.closest('.email-pawn-btn');
        if (emailBtn) {
            const pawnId = emailBtn.getAttribute('data-id');
            const customerId = emailBtn.getAttribute('data-customer');
            const originalText = emailBtn.innerHTML;
            
            try {
                emailBtn.innerHTML = 'Sending...';
                emailBtn.disabled = true;
                
                const response = await fetch(`${API_URL}/customers/${customerId}/pawn/${pawnId}/email`, {
                    method: 'POST'
                });

                
                const data = await response.json();
                
                if (!response.ok) {
                    throw new Error(data.error || 'Failed to email receipt');
                }
                
                emailBtn.innerHTML = '✅ Sent!';
                setTimeout(() => {
                    emailBtn.innerHTML = originalText;
                    emailBtn.disabled = false;
                }, 3000);
            } catch (error) {
                console.error('Error emailing receipt:', error);
                alert(error.message);
                emailBtn.innerHTML = originalText;
                emailBtn.disabled = false;
            }
        }
        
        // WhatsApp Receipt
        const waBtn = e.target.closest('.whatsapp-pawn-btn');
        if (waBtn) {
            const amount = waBtn.getAttribute('data-amount');
            const desc = waBtn.getAttribute('data-desc');
            const date = formatDate(waBtn.getAttribute('data-date'));
            const jama = waBtn.getAttribute('data-jama');
            const baki = waBtn.getAttribute('data-baki');
            const interest = waBtn.getAttribute('data-interest');
            const originalText = waBtn.innerHTML;
            
            const number = window.prompt("Enter customer's WhatsApp number (e.g. 9876543210):");
            if (number !== null) {
                // Formatted Bill Text using safe characters (no emojis to prevent  errors)
                const text = encodeURIComponent(
`========================
   *LJS JEWELLERS*
========================
*PAWN (GEHAN) RECEIPT*

*Date:* ${date}
*Item:* ${desc}
*Kitna Liya (Principal):* ₹${amount}

*Jama (Deposit):* ₹${jama}
*Baki (Balance):* ₹${baki}
*Interest Due:* ₹${interest}
========================
_Thank you for choosing LJS Jewellers_`
                );
                
                let cleanNumber = number.trim().replace(/[^0-9]/g, '');
                
                // Auto add India country code if user just entered 10 digits
                if (cleanNumber.length === 10) {
                    cleanNumber = '91' + cleanNumber;
                }
                
                const waUrl = cleanNumber 
                    ? `https://wa.me/${cleanNumber}?text=${text}` 
                    : `https://wa.me/?text=${text}`;
                
                window.open(waUrl, '_blank');
                
                // Show visual feedback that WhatsApp was opened
                waBtn.innerHTML = '✅ Opened!';
                setTimeout(() => {
                    waBtn.innerHTML = originalText;
                }, 3000);
            }
        }
        
        // Print Receipt
        const printBtn = e.target.closest('.print-pawn-btn');
        if (printBtn) {
            const customer = printBtn.getAttribute('data-customer');
            const date = formatDate(printBtn.getAttribute('data-date'));
            const amount = printBtn.getAttribute('data-amount');
            const desc = printBtn.getAttribute('data-desc');
            const rate = printBtn.getAttribute('data-rate');
            const phone = document.querySelector('#customerTable td:nth-child(3)') ? document.querySelector('#customerTable td:nth-child(3)').innerText : ''; // Best effort
            
            document.getElementById('printDate').innerText = date;
            document.getElementById('printCustomer').innerText = customer;
            document.getElementById('printPhone').innerText = phone;
            document.getElementById('printDesc').innerText = desc;
            document.getElementById('printRate').innerText = rate + '% per month';
            document.getElementById('printAmount').innerText = '₹' + amount;
            
            window.print();
        }
        
        // Open Payment Modal
        const payBtn = e.target.closest('.pay-btn');
        if (payBtn) {
            const pawnId = payBtn.getAttribute('data-id');
            payPawnIdInput.value = pawnId;
            paymentModal.style.display = 'block';
            fetchPayments(pawnId);
        }
    });

    // Handle Payment form submission
    paymentForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const pawnId = payPawnIdInput.value;
        const amount = document.getElementById('payAmount').value;
        const payment_type = document.getElementById('payType').value;

        if (currentRole === 'staff') {
            try {
                const response = await fetch(`${API_URL}/staff/submit`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        type: 'RECEIVE_PAYMENT',
                        staff_name: 'Staff Counter',
                        data: { pawn_id: pawnId, amount, payment_type }
                    })
                });
                const data = await response.json();
                alert('🚨 ' + data.message);
                document.getElementById('payAmount').value = '';
                paymentModal.style.display = 'none';
                return;
            } catch (err) {
                console.error(err);
                alert('Failed to submit payment.');
                return;
            }
        }

        try {
            const response = await fetch(`${API_URL}/pawns/${pawnId}/payments`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ amount, payment_type })
            });

            if (!response.ok) throw new Error('Failed to save payment');
            
            document.getElementById('payAmount').value = '';
            fetchPayments(pawnId); // Refresh history
            fetchDashboard(); // Refresh dash
        } catch (error) {
            console.error('Error adding payment:', error);
            alert('Failed to save payment.');
        }
    });

    async function fetchPayments(pawnId) {
        try {
            paymentHistoryList.innerHTML = '<tr><td colspan="3">Loading...</td></tr>';
            const response = await fetch(`${API_URL}/pawns/${pawnId}/payments`);
            const data = await response.json();
            
            if (!data.payments || data.payments.length === 0) {
                paymentHistoryList.innerHTML = '<tr><td colspan="3">No previous payments.</td></tr>';
            } else {
                paymentHistoryList.innerHTML = data.payments.map(p => `
                    <tr>
                        <td>${formatDate(p.payment_date)}</td>
                        <td>${escapeHtml(p.payment_type)}</td>
                        <td style="color:var(--gold-primary); font-weight:bold;">₹${p.amount}</td>
                    </tr>
                `).join('');
            }
        } catch (error) {
            console.error('Error fetching payments:', error);
            paymentHistoryList.innerHTML = '<tr><td colspan="3" style="color:red;">Error loading payments</td></tr>';
        }
    }

    // Interest Calculation Logic
    function calculateInterest(amount, rate, dateAdded, status, releaseDate) {
        rate = parseFloat(rate || 0);
        amount = parseFloat(amount || 0);
        if (rate === 0 || amount === 0) return 0;

        const start = new Date(dateAdded);
        const end = status === 'Released' && releaseDate ? new Date(releaseDate) : new Date();
        
        // Calculate total days difference
        const diffTime = Math.abs(end - start);
        const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
        
        const months = Math.floor(diffDays / 30);
        const extraDays = diffDays % 30;
        
        let chargeableMonths = months;
        
        if (extraDays > 0 && extraDays <= 5) {
            chargeableMonths += 1; // 1-5 din extra = 1 full month interest
        } else if (extraDays > 5 && extraDays <= 15) {
            chargeableMonths += 0.5; // 5 din se jyada aur 15 din tak = half month interest
        } else if (extraDays > 15) {
            chargeableMonths += (extraDays / 30); // 15 din se jyada = day wise interest
        } else if (months === 0 && extraDays === 0) {
            chargeableMonths = 1; // 0 days (same day) = within 5 days = 1 full month interest
        }

        return amount * (rate / 100) * chargeableMonths;
    }

    async function fetchCustomers() {
        try {
            const response = await fetch(`${API_URL}/customers`);
            const data = await response.json();
            customers = data.customers || [];
            filteredCustomers = [...customers];
            renderCustomers();
        } catch (error) {
            console.error('Error fetching customers:', error);
        }
    }

    async function fetchDashboard() {
        try {
            const response = await fetch(`${API_URL}/reports/dashboard`);
            const data = await response.json();
            
            // Set synced per-gram rates for pawn valuation & billing defaults
            window.currentGoldRate = data.goldRate || window.currentGoldRate || 7200;
            window.currentSilverRate = data.silverRate || window.currentSilverRate || 92;
            
            dashTotalPrincipal.innerText = '₹' + (data.totalActivePrincipal || 0).toLocaleString('en-IN');
            dashTotalInterest.innerText = '₹' + (data.totalInterestCollected || 0).toLocaleString('en-IN');
            dashTotalReleased.innerText = data.totalReleasedItems || 0;
            
            // Render High Risk Accounts
            const riskCountNum = data.highRiskAccounts ? data.highRiskAccounts.length : 0;
            highRiskCount.innerText = riskCountNum;
            if (riskCountNum === 0) {
                highRiskList.innerHTML = '';
                highRiskEmptyState.style.display = 'block';
                document.getElementById('highRiskTable').parentElement.style.display = 'none';
            } else {
                highRiskEmptyState.style.display = 'none';
                document.getElementById('highRiskTable').parentElement.style.display = 'block';

                const sortedRisks = [...data.highRiskAccounts].sort((a, b) => (b.baki - b.marketValue) - (a.baki - a.marketValue));
                highRiskList.innerHTML = sortedRisks.map(p => {
                    const number = (p.customer_phone || '').replace(/[^0-9]/g, '');
                    const waLink = number ? `https://wa.me/91${number}?text=${encodeURIComponent("⚠️ Alert from LJS Jewellers: The market value of your pawned item has dropped below your outstanding loan balance. Please visit the shop to clear your dues.")}` : '#';
                    const bakiFormatted = Math.round(p.baki || 0).toLocaleString('en-IN');
                    const valFormatted = Math.round(p.marketValue || 0).toLocaleString('en-IN');
                    const metalLabel = escapeHtml((p.item_metal_type || 'Gold').trim());
                    return `
                    <tr>
                        <td><strong>${escapeHtml(p.customer_name)}</strong><br><small>${escapeHtml(p.customer_phone || '')}</small></td>
                        <td>${escapeHtml(p.description)}<br><small>${p.item_weight_grams}g (${metalLabel})</small></td>
                        <td style="color:#ff4a4a; font-weight:bold;">₹${bakiFormatted}</td>
                        <td style="color:#ff9800; font-weight:bold;">₹${valFormatted}</td>
                        <td style="white-space:nowrap;">
                            <button type="button" class="pawn-btn open-risk-khaata-btn" data-customer-id="${p.customer_id}" style="background:#0f172a; color:#f8fafc; border:none; cursor:pointer; padding:5px 10px; border-radius:4px; margin-right:6px;">📖 Open Khaata</button>
                            <a href="${waLink}" target="_blank" class="pawn-btn" style="background:#ff4a4a; color:white; text-decoration:none; display:inline-block; padding:5px 10px; border-radius:4px;">💬 Alert</a>
                        </td>
                    </tr>
                `}).join('');

                highRiskList.querySelectorAll('.open-risk-khaata-btn').forEach(btn => {
                    btn.addEventListener('click', async () => {
                        const cid = btn.dataset.customerId;
                        if (!customers.find(c => c.id == cid)) await fetchCustomers();
                        openCustomerKhaata(cid);
                    });
                });
            }
            
            // Render Overdue Accounts
            const overdueCountNum = data.overdueAccounts ? data.overdueAccounts.length : 0;
            overdueCount.innerText = overdueCountNum;
            
            if (overdueCountNum === 0) {
                overdueEmptyState.style.display = 'block';
                document.getElementById('overdueTable').parentElement.style.display = 'none';
            } else {
                overdueEmptyState.style.display = 'none';
                document.getElementById('overdueTable').parentElement.style.display = 'block';
                
                overdueList.innerHTML = data.overdueAccounts.map(p => {
                    const number = (p.customer_phone || '').replace(/[^0-9]/g, '');
                    const waLink = number ? `https://wa.me/91${number}?text=${encodeURIComponent("Reminder: Your pawn interest is overdue. Please visit LJS Jewellers to clear the dues.")}` : '#';
                    return `
                    <tr>
                        <td><strong>${escapeHtml(p.customer_name)}</strong><br><small>${p.customer_phone}</small></td>
                        <td>${formatDate(p.date_added)}<br><small style="color:#d32f2f">Over 6 Months!</small></td>
                        <td style="color:var(--gold-primary); font-weight:bold;">₹${p.amount}</td>
                        <td>
                            <a href="${waLink}" target="_blank" class="pawn-btn" style="background:#25D366; color:white; text-decoration:none; display:inline-block; padding:5px 10px; border-radius:4px;">💬 Reminder</a>
                        </td>
                    </tr>
                `}).join('');
            }
        } catch (error) {
            console.error('Error fetching dashboard:', error);
        }
    }

    // Helper to get Credit Score Badge HTML
    function getScoreBadgeHtml(score) {
        score = parseInt(score || 700);
        let color = '#0284c7';
        let bg = '#e0f2fe';
        let label = 'Platinum Trust';
        
        if (score >= 800) {
            color = '#15803d'; bg = '#dcfce7'; label = 'Platinum Trust';
        } else if (score >= 700) {
            color = '#0369a1'; bg = '#e0f2fe'; label = 'Prime Trust';
        } else if (score >= 600) {
            color = '#b45309'; bg = '#fef3c7'; label = 'Average Trust';
        } else {
            color = '#b91c1c'; bg = '#fee2e2'; label = 'High Risk Alert';
        }

        return `<span class="badge" style="background: ${bg}; color: ${color}; font-weight: 800; font-size: 0.85rem; border: 1px solid ${color}40;" title="${label}">🎯 ${score} / 900</span>`;
    }

    function renderCustomers() {
        // Update count
        customerCount.textContent = filteredCustomers.length;

        // Toggle empty state vs table
        if (filteredCustomers.length === 0) {
            emptyState.style.display = 'block';
            tableContainer.style.display = 'none';
        } else {
            emptyState.style.display = 'none';
            tableContainer.style.display = 'block';
            
            // Render rows
            customerList.innerHTML = filteredCustomers.map(c => {
                let photoHtml = c.aadhar_photo ? `<a href="${c.aadhar_photo}" target="_blank"><img src="${c.aadhar_photo}" class="customer-avatar"></a>` : `<div class="customer-avatar" style="display:flex;align-items:center;justify-content:center;color:var(--text-muted);font-size:0.75rem;font-weight:700;">No Pic</div>`;
                const score = c.credit_score || 700;
                const scoreBadge = getScoreBadgeHtml(score);

                return `
                <tr>
                    <td data-label="Photo">${photoHtml}</td>
                    <td data-label="Name"><span class="customer-name-link" data-id="${c.id}" data-name="${escapeHtml(c.name)}" style="color:var(--accent-blue); font-weight:700; cursor:pointer;">${escapeHtml(c.name)}</span></td>
                    <td data-label="Trust Score">${scoreBadge}</td>
                    <td data-label="Phone"><strong>${escapeHtml(c.phone)}</strong></td>
                    <td data-label="Login PIN"><span class="badge" style="background:#f3f4f6; color:#374151; font-weight:700; font-family:sans-serif; font-size:0.8rem;">🔒 Encrypted</span></td>
                    <td data-label="Email">${escapeHtml(c.email || 'N/A')}</td>
                    <td data-label="D.O.B">${formatDate(c.dob)}</td>
                    <td data-label="Actions">
                        <div class="customer-row-actions" style="display: flex; gap: 0.5rem; align-items: center;">
                            <button class="btn-action view-khaata-btn" data-id="${c.id}" style="background: var(--accent-blue); color: white; border: none; font-weight: 700; padding: 0.45rem 0.9rem; border-radius: var(--radius-sm); cursor: pointer; display: flex; align-items: center; gap: 0.35rem;">📖 Open Khaata</button>
                            <button class="btn-action btn-action-delete delete-btn" data-id="${c.id}" style="padding: 0.45rem 0.65rem; border-radius: var(--radius-sm);" title="Delete Customer">🗑️</button>
                        </div>
                    </td>
                </tr>
            `}).join('');
        }
    }

    // Helper to prevent XSS
    function escapeHtml(unsafe) {
        if (!unsafe) return '';
        return unsafe.toString()
             .replace(/&/g, "&amp;")
             .replace(/</g, "&lt;")
             .replace(/>/g, "&gt;")
             .replace(/"/g, "&quot;")
             .replace(/'/g, "&#039;");
    }

    // Helper to format date nicely
    function formatDate(dateStr) {
        if (!dateStr || dateStr === 'N/A') return 'N/A';
        try {
            const options = { year: 'numeric', month: 'short', day: 'numeric' };
            return new Date(dateStr).toLocaleDateString(undefined, options);
        } catch (e) {
            return dateStr;
        }
    }

    if (meltForm) {
        meltForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const pawnId = document.getElementById('meltPawnId').value;
            const customerId = document.getElementById('meltCustomerId').value;
            const melt_pure_weight = document.getElementById('meltPureWeight').value;
            const melt_notes = document.getElementById('meltNotes').value;

            try {
                const response = await fetch(`${API_URL}/customers/${customerId}/pawn/${pawnId}/melt`, {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ melt_pure_weight, melt_notes })
                });

                if (!response.ok) throw new Error('Failed to melt');
                
                meltForm.reset();
                if (meltModal) meltModal.style.display = 'none';
                fetchPawns(customerId);
                fetchDashboard();
                alert('Gehna marked as Melted successfully!');
            } catch (error) {
                console.error('Error melting:', error);
                alert('Failed to mark as melted.');
            }
        });
    }

    // QR Passbook Logic
    const qrCustomerName = document.getElementById('qrCustomerName');
    const qrCustomerPhone = document.getElementById('qrCustomerPhone');
    const qrStatusBadge = document.getElementById('qrStatusBadge');
    const qrCodeContainer = document.getElementById('qrCodeContainer');
    const toggleQrStatusBtn = document.getElementById('toggleQrStatusBtn');
    const shareQrWaBtn = document.getElementById('shareQrWaBtn');
    const copyQrLinkBtn = document.getElementById('copyQrLinkBtn');

    let currentQrCustomer = null;

    async function openQrPassModal(customerId) {
        try {
            qrCodeContainer.innerHTML = '<p style="font-size:0.85rem; color:var(--text-muted);">Loading QR...</p>';
            customerQrModal.style.display = 'block';

            const res = await fetch(`${API_URL}/customers/${customerId}/qr-pass`);
            const data = await res.json();

            if (!res.ok) throw new Error(data.error || 'Failed to fetch QR');

            currentQrCustomer = data;
            qrCustomerName.textContent = data.name;
            qrCustomerPhone.textContent = `📞 ${data.phone}`;

            updateQrStatusUI(data.qr_active);

            // Construct Pass URL
            let passHost = window.location.host;
            if ((window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') && data.server_ip && data.server_ip !== 'localhost') {
                passHost = `${data.server_ip}:${window.location.port || data.port || 3001}`;
            }
            const passUrl = `${window.location.protocol}//${passHost}/passbook.html?token=${data.qr_token}`;
            currentQrCustomer.passUrl = passUrl;

            // Render QR Code using QRCode.js with API fallback
            qrCodeContainer.innerHTML = '';
            let rendered = false;
            if (typeof QRCode !== 'undefined') {
                try {
                    new QRCode(qrCodeContainer, {
                        text: passUrl,
                        width: 180,
                        height: 180,
                        colorDark: "#0f172a",
                        colorLight: "#ffffff"
                    });
                    rendered = true;
                } catch(err) {
                    console.warn('QRCode JS error, using fallback:', err);
                }
            }
            if (!rendered) {
                qrCodeContainer.innerHTML = `<img src="https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=${encodeURIComponent(passUrl)}" alt="QR Code" style="width:180px;height:180px;border-radius:8px;">`;
            }

        } catch (e) {
            console.error(e);
            alert('Could not load QR Pass.');
            customerQrModal.style.display = 'none';
        }
    }

    function updateQrStatusUI(isActive) {
        if (isActive === 1 || isActive === true) {
            qrStatusBadge.innerText = '🟢 Active Pass';
            qrStatusBadge.style.background = '#dcfce7';
            qrStatusBadge.style.color = '#15803d';

            toggleQrStatusBtn.innerText = '🔴 Deactivate QR Pass';
            toggleQrStatusBtn.style.background = 'var(--error)';
        } else {
            qrStatusBadge.innerText = '🔴 Deactivated Pass';
            qrStatusBadge.style.background = '#fee2e2';
            qrStatusBadge.style.color = '#991b1b';

            toggleQrStatusBtn.innerText = '🟢 Activate QR Pass';
            toggleQrStatusBtn.style.background = 'var(--success)';
        }
    }

    if (toggleQrStatusBtn) {
        toggleQrStatusBtn.addEventListener('click', async () => {
            if (!currentQrCustomer) return;
            const newStatus = currentQrCustomer.qr_active === 1 ? 0 : 1;

            try {
                const res = await fetch(`${API_URL}/customers/${currentQrCustomer.id}/qr-status`, {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ qr_active: newStatus })
                });
                const data = await res.json();
                if (data.success) {
                    currentQrCustomer.qr_active = newStatus;
                    updateQrStatusUI(newStatus);
                    alert(newStatus === 1 ? 'QR Pass activated!' : 'QR Pass deactivated!');
                }
            } catch (e) {
                console.error(e);
                alert('Failed to update pass status');
            }
        });
    }

    if (shareQrWaBtn) {
        shareQrWaBtn.addEventListener('click', () => {
            if (!currentQrCustomer) return;
            const passUrl = currentQrCustomer.passUrl || `${window.location.origin}/passbook.html?token=${currentQrCustomer.qr_token}`;
            const msg = `Namaste ${currentQrCustomer.name} Ji,\nHere is your Live Digital Passbook link from *LJS Jewellers*:\n\n${passUrl}\n\nYou can click the link above anytime to view your Gehna, Byaaj & Payment ledger summary.\n\nThank you!`;
            let cleanNumber = (currentQrCustomer.phone || '').replace(/[^0-9]/g, '');
            if (cleanNumber.length === 10) cleanNumber = '91' + cleanNumber;
            window.open(`https://wa.me/${cleanNumber}?text=${encodeURIComponent(msg)}`, '_blank');
        });
    }

    if (copyQrLinkBtn) {
        copyQrLinkBtn.addEventListener('click', () => {
            if (!currentQrCustomer) return;
            const passUrl = currentQrCustomer.passUrl || `${window.location.origin}/passbook.html?token=${currentQrCustomer.qr_token}`;
            navigator.clipboard.writeText(passUrl).then(() => {
                const orig = copyQrLinkBtn.innerText;
                copyQrLinkBtn.innerText = '✅ Copied!';
                setTimeout(() => copyQrLinkBtn.innerText = orig, 2500);
            });
        });
    }

    // Common Counter QR Logic
    const commonQrBtn = document.getElementById('commonQrBtn');
    const commonQrContainer = document.getElementById('commonQrContainer');
    const printCommonQrBtn = document.getElementById('printCommonQrBtn');
    const copyCommonQrLinkBtn = document.getElementById('copyCommonQrLinkBtn');

    let currentCommonPortalUrl = '';

    if (commonQrBtn) {
        commonQrBtn.addEventListener('click', async () => {
            try {
                commonQrContainer.innerHTML = '<p style="font-size:0.85rem; color:var(--text-muted);">Loading QR...</p>';
                commonQrModal.style.display = 'block';

                const res = await fetch(`${API_URL}/system/common-qr`);
                const sysData = await res.json();

                let host = window.location.host;
                if ((window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') && sysData.server_ip && sysData.server_ip !== 'localhost') {
                    host = `${sysData.server_ip}:${sysData.port || 3001}`;
                }
                currentCommonPortalUrl = `${window.location.protocol}//${host}/portal.html`;

                commonQrContainer.innerHTML = '';
                let rendered = false;
                if (typeof QRCode !== 'undefined') {
                    try {
                        new QRCode(commonQrContainer, {
                            text: currentCommonPortalUrl,
                            width: 180,
                            height: 180,
                            colorDark: "#0f172a",
                            colorLight: "#ffffff"
                        });
                        rendered = true;
                    } catch(e) {}
                }
                if (!rendered) {
                    commonQrContainer.innerHTML = `<img src="https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=${encodeURIComponent(currentCommonPortalUrl)}" alt="Common QR Code" style="width:180px;height:180px;border-radius:8px;">`;
                }
            } catch (err) {
                console.error(err);
                alert('Could not load Common QR.');
            }
        });
    }

    if (copyCommonQrLinkBtn) {
        copyCommonQrLinkBtn.addEventListener('click', () => {
            if (!currentCommonPortalUrl) return;
            navigator.clipboard.writeText(currentCommonPortalUrl).then(() => {
                const orig = copyCommonQrLinkBtn.innerText;
                copyCommonQrLinkBtn.innerText = '✅ Copied!';
                setTimeout(() => copyCommonQrLinkBtn.innerText = orig, 2500);
            });
        });
    }

    if (printCommonQrBtn) {
        printCommonQrBtn.addEventListener('click', () => {
            window.print();
        });
    }

    // -------------------------------------------------------------
    // ⏳ RECOVERY TIME HUB ENGINE (Oldest Accounts Target Engine)
    // -------------------------------------------------------------
    const navRecoveryBtn = document.getElementById('navRecoveryBtn');
    const recoveryView = document.getElementById('recoveryView');
    const recoveryTargetInput = document.getElementById('recoveryTargetInput');
    const calculateRecoveryBtn = document.getElementById('calculateRecoveryBtn');
    const downloadRecoveryBtn = document.getElementById('downloadRecoveryBtn');
    const recTargetDisplay = document.getElementById('recTargetDisplay');
    const recCalculatedDisplay = document.getElementById('recCalculatedDisplay');
    const recCountDisplay = document.getElementById('recCountDisplay');
    const recOldestDateDisplay = document.getElementById('recOldestDateDisplay');
    const recoveryList = document.getElementById('recoveryList');
    const recoveryEmptyState = document.getElementById('recoveryEmptyState');
    const recoveryTable = document.getElementById('recoveryTable');
    const recBadge = document.getElementById('recBadge');

    let currentRecoveryQueue = [];

    if (navRecoveryBtn && recoveryView) {
        navRecoveryBtn.addEventListener('click', () => {
            hideAllViews();
            recoveryView.style.display = 'block';
            navRecoveryBtn.classList.add('active-tab');
            setMobileBottomNavActive('recovery');
            scrollTabIntoView(navRecoveryBtn);
        });
    }

    if (calculateRecoveryBtn) {
        calculateRecoveryBtn.addEventListener('click', () => {
            const targetVal = parseFloat(recoveryTargetInput ? recoveryTargetInput.value : 0);
            if (!targetVal || targetVal <= 0) {
                alert('⚠️ Kripya recovery target amount (₹) enter karein!');
                return;
            }
            calculateRecoveryQueue(targetVal);
        });
    }

    async function calculateRecoveryQueue(targetAmount) {
        try {
            if (recoveryList) recoveryList.innerHTML = '<tr><td colspan="8" style="text-align:center;">Calculating Oldest Pawns Queue...</td></tr>';
            if (recoveryEmptyState) recoveryEmptyState.style.display = 'none';
            if (recoveryTable && recoveryTable.parentElement) recoveryTable.parentElement.style.display = 'block';

            const res = await fetch(`${API_URL}/recovery-pawns`);
            const data = await res.json();
            const allActivePawns = data.pawns || [];

            if (allActivePawns.length === 0) {
                if (recoveryEmptyState) recoveryEmptyState.style.display = 'block';
                if (recoveryTable && recoveryTable.parentElement) recoveryTable.parentElement.style.display = 'none';
                if (recTargetDisplay) recTargetDisplay.textContent = `₹${targetAmount.toLocaleString('en-IN')}`;
                if (recCalculatedDisplay) recCalculatedDisplay.textContent = '₹0';
                if (recCountDisplay) recCountDisplay.textContent = '0 Items';
                if (recOldestDateDisplay) recOldestDateDisplay.textContent = '-';
                if (recBadge) recBadge.textContent = '0 Queue';
                return;
            }

            // Calculate total recoverable for each active pawn & accumulate oldest first
            let totalAccumulated = 0;
            const queue = [];

            for (const p of allActivePawns) {
                const interest = calculateInterest(p.amount, p.interest_rate, p.date_added, 'Active');
                const totalJama = parseFloat(p.total_jama) || 0;
                const principalAmt = parseFloat(p.amount) || 0;
                const baki = (principalAmt + interest) - totalJama;

                if (baki > 0) {
                    queue.push({
                        ...p,
                        calculatedInterest: interest,
                        totalJama: totalJama,
                        totalRecoverable: baki
                    });
                    totalAccumulated += baki;
                    if (totalAccumulated >= targetAmount) {
                        break; // Target reached
                    }
                }
            }

            currentRecoveryQueue = queue;

            // Render stats
            if (recTargetDisplay) recTargetDisplay.textContent = `₹${targetAmount.toLocaleString('en-IN')}`;
            if (recCalculatedDisplay) recCalculatedDisplay.textContent = `₹${Math.round(totalAccumulated).toLocaleString('en-IN')}`;
            if (recCountDisplay) recCountDisplay.textContent = `${queue.length} Accounts`;
            if (recBadge) recBadge.textContent = `${queue.length} Selected`;

            if (queue.length > 0 && recOldestDateDisplay) {
                recOldestDateDisplay.textContent = formatDate(queue[0].date_added);
            }

            renderRecoveryTable(queue);

        } catch (err) {
            console.error('Error calculating recovery queue:', err);
            if (recoveryList) recoveryList.innerHTML = '<tr><td colspan="8" style="color:red; text-align:center;">Failed to calculate recovery queue.</td></tr>';
        }
    }

    function renderRecoveryTable(queue) {
        if (!recoveryList) return;
        if (queue.length === 0) {
            if (recoveryEmptyState) recoveryEmptyState.style.display = 'block';
            if (recoveryTable && recoveryTable.parentElement) recoveryTable.parentElement.style.display = 'none';
            return;
        }

        if (recoveryEmptyState) recoveryEmptyState.style.display = 'none';
        if (recoveryTable && recoveryTable.parentElement) recoveryTable.parentElement.style.display = 'block';

        recoveryList.innerHTML = queue.map(p => {
            const startDate = new Date(p.date_added);
            const diffDays = Math.ceil(Math.abs(new Date() - startDate) / (1000 * 60 * 60 * 24));
            const months = (diffDays / 30.4375).toFixed(1);
            const locker = p.locker_location || 'Safe Vault';

            let waMsg = `Namaste ${p.customer_name} Ji,\nLJS Jewellers se nivedan hai ki aapke Girvi Gehna (${p.description}) ki samay seema ${months} mahine ho chuki hai.\n\nTotal Due Amount: ₹${Math.round(p.totalRecoverable).toLocaleString('en-IN')}\n\nKripya dukan par aakar apna byaaj/hisab jama karein. Dhanyawad!`;
            let cleanPhone = (p.customer_phone || '').replace(/[^0-9]/g, '');
            if (cleanPhone.length === 10) cleanPhone = '91' + cleanPhone;
            const waUrl = `https://wa.me/${cleanPhone}?text=${encodeURIComponent(waMsg)}`;

            return `
            <tr>
                <td style="vertical-align: top;">
                    <strong>${formatDate(p.date_added)}</strong><br>
                    <span class="badge" style="background:#fee2e2; color:#991b1b; font-size:0.75rem; margin-top:3px; display:inline-block;">⏱️ ${months} Mo (${diffDays} Days)</span>
                </td>
                <td style="vertical-align: top;">
                    <strong style="color:var(--navy-header); font-size:0.95rem;">${escapeHtml(p.customer_name)}</strong><br>
                    <small style="color:var(--text-muted);">📱 ${escapeHtml(p.customer_phone)}</small>
                </td>
                <td style="vertical-align: top;">
                    <strong>${escapeHtml(p.description)}</strong><br>
                    <small style="color:var(--text-secondary);">${p.item_metal_type || 'Gold'} | ${p.item_weight_grams || 0}g</small>
                </td>
                <td style="vertical-align: top;">
                    <span class="badge" style="background:#f1f5f9; color:#334155; border:1px solid #cbd5e1; font-weight:700;">🔐 ${escapeHtml(locker)}</span>
                </td>
                <td style="vertical-align: top; font-weight: bold; color: var(--navy-header);">₹${p.amount}</td>
                <td style="vertical-align: top; font-weight: bold; color: #d97706;">₹${p.calculatedInterest.toFixed(0)}</td>
                <td style="vertical-align: top; font-weight: 800; color: #dc2626; font-size: 1.15rem;">₹${Math.round(p.totalRecoverable).toLocaleString('en-IN')}</td>
                <td style="vertical-align: top; text-align: right; min-width: 140px;">
                    <a href="${waUrl}" target="_blank" class="btn-primary" style="display:inline-flex; align-items:center; gap:4px; padding:0.4rem 0.75rem; font-size:0.8rem; background:#25D366; color:white; text-decoration:none; border-radius:var(--radius-pill); font-weight:700;">💬 Remind WA</a>
                    <button class="view-khaata-btn btn-primary" data-id="${p.customer_id}" style="padding:0.4rem 0.75rem; font-size:0.8rem; background:var(--accent-blue); color:white; width:auto; border-radius:var(--radius-pill); margin-top:4px;">📖 Khaata</button>
                </td>
            </tr>
            `;
        }).join('');
    }

    if (downloadRecoveryBtn) {
        downloadRecoveryBtn.addEventListener('click', () => {
            if (currentRecoveryQueue.length === 0) {
                alert('Pehle recovery queue calculate karein!');
                return;
            }
            let csv = 'Customer,Phone,Pawn Date,Age Days,Description,Locker Location,Principal,Interest,Total Recoverable\n';
            currentRecoveryQueue.forEach(p => {
                const diffDays = Math.ceil(Math.abs(new Date() - new Date(p.date_added)) / (1000 * 60 * 60 * 24));
                csv += `"${p.customer_name}","${p.customer_phone}","${p.date_added}",${diffDays},"${p.description}","${p.locker_location || 'Safe Vault'}",${p.amount},${p.calculatedInterest},${p.totalRecoverable}\n`;
            });

            const blob = new Blob([csv], { type: 'text/csv' });
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.setAttribute('href', url);
            a.setAttribute('download', `Recovery_Target_Report_${new Date().toISOString().substring(0, 10)}.csv`);
            a.click();
        });
    }

    // -------------------------------------------------------------
    // 🔄 PAWN RENEWAL / BYAAJ CLOSING LOGIC
    // -------------------------------------------------------------
    const renewPawnForm = document.getElementById('renewPawnForm');
    const renewPawnModal = document.getElementById('renewPawnModal');
    const closeRenewModal = document.getElementById('closeRenewModal');
    const renewPrincipalAdjustType = document.getElementById('renewPrincipalAdjustType');
    const renewAdjustAmount = document.getElementById('renewAdjustAmount');
    const renewNewPrincipalDisplay = document.getElementById('renewNewPrincipalDisplay');

    if (closeRenewModal && renewPawnModal) closeRenewModal.onclick = () => renewPawnModal.style.display = 'none';

    function updateRenewNewPrincipal() {
        const baseP = parseFloat(renewPawnForm ? renewPawnForm.dataset.basePrincipal : 0) || 0;
        const type = renewPrincipalAdjustType ? renewPrincipalAdjustType.value : 'NONE';
        const adj = parseFloat(renewAdjustAmount ? renewAdjustAmount.value : 0) || 0;

        let newP = baseP;
        if (type === 'REDUCE') {
            newP = Math.max(0, baseP - adj);
        } else if (type === 'TOPUP') {
            newP = baseP + adj;
        }

        if (renewNewPrincipalDisplay) renewNewPrincipalDisplay.textContent = `₹${Math.round(newP).toLocaleString('en-IN')}`;
    }

    if (renewPrincipalAdjustType) renewPrincipalAdjustType.addEventListener('change', updateRenewNewPrincipal);
    if (renewAdjustAmount) renewAdjustAmount.addEventListener('input', updateRenewNewPrincipal);

    if (renewPawnForm) {
        renewPawnForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const pawnId = document.getElementById('renewPawnId').value;
            const customerId = document.getElementById('renewCustomerId').value;
            const interest_collected = document.getElementById('renewInterestCollected').value;
            const new_interest_rate = document.getElementById('renewInterestRate').value;
            const new_locker_location = document.getElementById('renewLockerLocation').value;
            const notes = document.getElementById('renewNotes').value;

            const baseP = parseFloat(renewPawnForm.dataset.basePrincipal) || 0;
            const type = renewPrincipalAdjustType ? renewPrincipalAdjustType.value : 'NONE';
            const adj = parseFloat(renewAdjustAmount ? renewAdjustAmount.value : 0) || 0;

            let new_principal_amount = baseP;
            if (type === 'REDUCE') {
                new_principal_amount = Math.max(0, baseP - adj);
            } else if (type === 'TOPUP') {
                new_principal_amount = baseP + adj;
            }

            try {
                const response = await fetch(`${API_URL}/customers/${customerId}/pawn/${pawnId}/renew`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        interest_collected,
                        new_principal_amount,
                        new_interest_rate,
                        new_locker_location,
                        notes
                    })
                });

                if (!response.ok) throw new Error('Failed to renew pawn receipt.');

                const data = await response.json();
                alert('✅ ' + data.message);
                if (renewPawnModal) renewPawnModal.style.display = 'none';
                fetchPawns(customerId);
                fetchDashboard();
            } catch (err) {
                console.error('Error renewing pawn:', err);
                alert('❌ Failed to renew pawn. Check console for details.');
            }
        });
    }

    // =========================================================
    // ADMIN AI COPILOT (SMART ASSISTANT) FRONTEND CLIENT
    // =========================================================
    const aiAssistantTriggerBtn = document.getElementById('aiAssistantTriggerBtn');
    const aiAssistantDrawer = document.getElementById('aiAssistantDrawer');
    const aiCloseDrawerBtn = document.getElementById('aiCloseDrawerBtn');
    const aiClearChatBtn = document.getElementById('aiClearChatBtn');
    const aiPromptInput = document.getElementById('aiPromptInput');
    const aiSendBtn = document.getElementById('aiSendBtn');
    const aiVoiceBtn = document.getElementById('aiVoiceBtn');
    const aiVoiceStatus = document.getElementById('aiVoiceStatus');
    const aiMessagesContainer = document.getElementById('aiMessagesContainer');
    const aiChipsBar = document.getElementById('aiChipsBar');

    function openAiDrawer() {
        if (aiAssistantDrawer) {
            aiAssistantDrawer.classList.add('active');
            if (aiPromptInput) {
                setTimeout(() => aiPromptInput.focus(), 300);
            }
        }
    }

    function closeAiDrawer() {
        if (aiAssistantDrawer) {
            aiAssistantDrawer.classList.remove('active');
        }
    }

    if (aiAssistantTriggerBtn) {
        aiAssistantTriggerBtn.addEventListener('click', openAiDrawer);
    }

    if (aiCloseDrawerBtn) {
        aiCloseDrawerBtn.addEventListener('click', closeAiDrawer);
    }

    if (aiAssistantDrawer) {
        aiAssistantDrawer.addEventListener('click', (e) => {
            if (e.target === aiAssistantDrawer) {
                closeAiDrawer();
            }
        });
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && aiAssistantDrawer && aiAssistantDrawer.classList.contains('active')) {
            closeAiDrawer();
        }
    });

    if (aiClearChatBtn) {
        aiClearChatBtn.addEventListener('click', () => {
            if (!aiMessagesContainer) return;
            aiMessagesContainer.innerHTML = `
                <div class="ai-msg ai-msg-bot">
                    <div class="ai-msg-avatar">🤖</div>
                    <div class="ai-msg-content">
                        <div class="ai-msg-bubble">
                            <p><strong>Namaste Admin Ji! 🙏</strong></p>
                            <p>Chat clear kar di gayi hai. Aap naya prompt de sakte hain.</p>
                        </div>
                        <span class="ai-msg-time">Live AI Ready</span>
                    </div>
                </div>
            `;
        });
    }

    // Preset chip clicks
    if (aiChipsBar) {
        aiChipsBar.querySelectorAll('.ai-chip').forEach(chip => {
            chip.addEventListener('click', () => {
                const promptText = chip.getAttribute('data-prompt');
                if (promptText) {
                    window.sendAiPrompt(promptText);
                }
            });
        });
    }

    // Markdown Parser helper for AI messages
    function parseAiMarkdown(text) {
        if (!text) return '';
        let escaped = text
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;');
        
        // Bold **text**
        escaped = escaped.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
        // Italic *text*
        escaped = escaped.replace(/\*(.*?)\*/g, '<em>$1</em>');
        // Bullet points • or -
        escaped = escaped.replace(/^[•\-]\s*(.*)$/gm, '<div style="margin-left: 8px; display: flex; gap: 4px;"><span>•</span><span>$1</span></div>');
        // Line breaks
        escaped = escaped.replace(/\n\n/g, '<div style="height: 8px;"></div>');
        escaped = escaped.replace(/\n/g, '<br>');

        return escaped;
    }

    function appendUserMessage(text) {
        if (!aiMessagesContainer) return;
        const timeStr = new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', hour12: true });
        const msgDiv = document.createElement('div');
        msgDiv.className = 'ai-msg ai-msg-user';
        msgDiv.innerHTML = `
            <div class="ai-msg-avatar">👤</div>
            <div class="ai-msg-content">
                <div class="ai-msg-bubble">
                    <p style="margin: 0;">${escapeHtml(text)}</p>
                </div>
                <span class="ai-msg-time">${timeStr}</span>
            </div>
        `;
        aiMessagesContainer.appendChild(msgDiv);
        aiMessagesContainer.scrollTop = aiMessagesContainer.scrollHeight;
    }

    function appendBotLoading() {
        if (!aiMessagesContainer) return null;
        const loaderDiv = document.createElement('div');
        loaderDiv.className = 'ai-msg ai-msg-bot ai-loader-msg';
        loaderDiv.innerHTML = `
            <div class="ai-msg-avatar">🤖</div>
            <div class="ai-msg-content">
                <div class="ai-msg-bubble" style="padding: 10px 14px;">
                    <div class="ai-typing-dots">
                        <span></span><span></span><span></span>
                    </div>
                </div>
            </div>
        `;
        aiMessagesContainer.appendChild(loaderDiv);
        aiMessagesContainer.scrollTop = aiMessagesContainer.scrollHeight;
        return loaderDiv;
    }

    function renderAiCardsHtml(cards = [], quickActions = []) {
        let html = '';

        if (cards && cards.length > 0) {
            html += '<div class="ai-card-wrap">';
            cards.forEach(card => {
                if (card.type === 'rokad_stat') {
                    html += `
                        <div class="ai-stat-card">
                            <div style="font-size: 0.76rem; font-weight: 700; color: #fef08a; display:flex; justify-content:space-between;">
                                <span>📅 Rokad Overview</span>
                                <span>${card.date}</span>
                            </div>
                            <div class="ai-stat-grid">
                                <div class="ai-stat-item">
                                    <div class="ai-stat-label">🟢 Total Jama</div>
                                    <div class="ai-stat-value jama">₹${Math.round(card.totalJama).toLocaleString('en-IN')}</div>
                                </div>
                                <div class="ai-stat-item">
                                    <div class="ai-stat-label">🔴 Total Naame</div>
                                    <div class="ai-stat-value naame">₹${Math.round(card.totalNaame).toLocaleString('en-IN')}</div>
                                </div>
                            </div>
                            <div style="margin-top: 8px; padding-top: 8px; border-top: 1px solid rgba(255,255,255,0.08); display:flex; justify-content:space-between; font-size:0.8rem;">
                                <span style="color:#94a3b8;">Net In Hand:</span>
                                <strong style="color: ${card.netCashFlow >= 0 ? '#10b981' : '#f43f5e'};">
                                    ${card.netCashFlow >= 0 ? '+' : ''}₹${Math.round(card.netCashFlow).toLocaleString('en-IN')}
                                </strong>
                            </div>
                        </div>
                    `;
                } else if (card.type === 'overdue_card') {
                    html += `
                        <div class="ai-stat-card" style="border-left: 3px solid #ef4444;">
                            <div style="display:flex; justify-content:space-between; align-items:flex-start;">
                                <div>
                                    <strong style="color:#f8fafc; font-size:0.88rem;">${escapeHtml(card.customerName)}</strong>
                                    <div style="font-size:0.75rem; color:#94a3b8;">📞 ${escapeHtml(card.phone || 'N/A')}</div>
                                </div>
                                <span style="background:rgba(239,68,68,0.2); color:#fca5a5; font-size:0.68rem; padding:2px 6px; border-radius:4px; font-weight:700;">
                                    ⏳ ${card.months} mo overdue
                                </span>
                            </div>
                            <div style="margin-top:6px; font-size:0.8rem; color:#cbd5e1;">
                                Item: <em>${escapeHtml(card.item)}</em>
                            </div>
                            <div style="display:flex; justify-content:space-between; margin-top:6px; font-size:0.8rem; background:rgba(255,255,255,0.03); padding:6px; border-radius:4px;">
                                <span>Principal: <strong>₹${Math.round(card.principal).toLocaleString('en-IN')}</strong></span>
                                <span>Total Due: <strong style="color:#f59e0b;">₹${Math.round(card.totalDue).toLocaleString('en-IN')}</strong></span>
                            </div>
                            <div style="display:flex; gap:6px; margin-top:8px;">
                                <button type="button" class="ai-action-btn" data-action="open_customer" data-customer-id="${card.customerId}" style="flex:1;">👁️ View Profile</button>
                                ${card.phone ? `<button type="button" class="ai-action-btn" data-action="whatsapp_customer" data-phone="${escapeHtml(card.phone)}" data-name="${escapeHtml(card.customerName)}" data-total-due="${card.totalDue}" style="background:#16a34a; color:#fff; border:none; flex:1;">💬 WhatsApp</button>` : ''}
                            </div>
                        </div>
                    `;
                } else if (card.type === 'customer_profile_card') {
                    const c = card.customer;
                    html += `
                        <div class="ai-stat-card" style="border-color: rgba(212, 175, 55, 0.6); background: rgba(30, 41, 59, 0.9);">
                            <div style="display:flex; justify-content:space-between; align-items:center;">
                                <strong style="color:#fef08a; font-size:0.95rem;">${escapeHtml(c.name)}</strong>
                                <span style="font-size:0.75rem; color:#94a3b8;">ID #${c.id}</span>
                            </div>
                            <div style="font-size:0.76rem; color:#cbd5e1; margin-top:3px;">
                                📞 ${escapeHtml(c.phone || 'N/A')} | 🏠 ${escapeHtml(c.address || 'N/A')}
                            </div>
                            <div class="ai-stat-grid">
                                <div class="ai-stat-item">
                                    <div class="ai-stat-label">Active Principal</div>
                                    <div class="ai-stat-value gold">₹${Math.round(card.totalActiveLoan).toLocaleString('en-IN')}</div>
                                </div>
                                <div class="ai-stat-item">
                                    <div class="ai-stat-label">Net Payable Today</div>
                                    <div class="ai-stat-value" style="color:#38bdf8;">₹${Math.round(card.netTotalCustomerDue).toLocaleString('en-IN')}</div>
                                </div>
                            </div>
                        </div>
                    `;
                }
            });
            html += '</div>';
        }

        // Quick action buttons
        if (quickActions && quickActions.length > 0) {
            html += '<div class="ai-quick-actions-row">';
            quickActions.forEach(qa => {
                if (qa.action === 'navigate_tab') {
                    html += `<button type="button" class="ai-action-btn" data-action="navigate_tab" data-tab="${escapeHtml(qa.tab || '')}">${escapeHtml(qa.label)}</button>`;
                } else if (qa.action === 'send_prompt') {
                    html += `<button type="button" class="ai-action-btn" data-action="send_prompt" data-prompt="${escapeHtml(qa.prompt || '')}">${escapeHtml(qa.label)}</button>`;
                } else if (qa.action === 'open_customer') {
                    html += `<button type="button" class="ai-action-btn" data-action="open_customer" data-customer-id="${qa.customerId}">${escapeHtml(qa.label)}</button>`;
                } else if (qa.action === 'whatsapp_customer') {
                    html += `<button type="button" class="ai-action-btn" data-action="whatsapp_customer" data-phone="${escapeHtml(qa.phone || '')}" data-name="${escapeHtml(qa.name || '')}" data-total-due="${qa.totalDue || 0}" style="background:#16a34a; color:#fff; border:none;">${escapeHtml(qa.label)}</button>`;
                }
            });
            html += '</div>';
        }

        return html;
    }

    function appendBotResponse(data) {
        if (!aiMessagesContainer) return;
        const timeStr = new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', hour12: true });
        const msgDiv = document.createElement('div');
        msgDiv.className = 'ai-msg ai-msg-bot';

        const parsedSummary = parseAiMarkdown(data.summary || data.message || 'Hisab details processed.');
        const richCardsHtml = renderAiCardsHtml(data.cards, data.quickActions);

        msgDiv.innerHTML = `
            <div class="ai-msg-avatar">🤖</div>
            <div class="ai-msg-content">
                <div class="ai-msg-bubble">
                    ${parsedSummary}
                    ${richCardsHtml}
                </div>
                <span class="ai-msg-time">${timeStr} • AI Munimji</span>
            </div>
        `;
        aiMessagesContainer.appendChild(msgDiv);
        aiMessagesContainer.scrollTop = aiMessagesContainer.scrollHeight;
    }

    // Attach click listener on aiMessagesContainer for robust event delegation
    if (aiMessagesContainer) {
        aiMessagesContainer.addEventListener('click', (e) => {
            const btn = e.target.closest('.ai-action-btn[data-action]');
            if (!btn) return;
            const action = btn.getAttribute('data-action');
            if (action === 'open_customer') {
                const custId = btn.getAttribute('data-customer-id');
                if (custId) window.openCustomerProfile(custId);
            } else if (action === 'whatsapp_customer') {
                const phone = btn.getAttribute('data-phone');
                const name = btn.getAttribute('data-name');
                const totalDue = btn.getAttribute('data-total-due');
                window.sendWhatsAppSlip(phone, name, totalDue);
            } else if (action === 'send_prompt') {
                const prompt = btn.getAttribute('data-prompt');
                if (prompt) window.sendAiPrompt(prompt);
            } else if (action === 'navigate_tab') {
                const tab = btn.getAttribute('data-tab');
                if (tab) window.switchAppTab(tab);
            }
        });
    }

    // Global action dispatcher for buttons rendered inside AI drawer
    window.sendAiPrompt = function (promptText) {
        if (aiPromptInput) {
            aiPromptInput.value = promptText;
        }
        openAiDrawer();
        window.handleAiFormSubmit();
    };

    window.switchAppTab = function (tabName) {
        closeAiDrawer();
        if (tabName === 'rokad' && navRokadBtn) navRokadBtn.click();
        else if (tabName === 'analytics' && navAnalyticsBtn) navAnalyticsBtn.click();
        else if (tabName === 'recovery') {
            const navRecoveryBtnEl = document.getElementById('navRecoveryBtn');
            if (navRecoveryBtnEl) navRecoveryBtnEl.click();
        } else if (tabName === 'khaata') {
            const navKhaataBtnEl = document.getElementById('navKhaataBtn');
            if (navKhaataBtnEl) navKhaataBtnEl.click();
        } else if (tabName === 'billing' || tabName === 'invoices' || tabName === 'bill') {
            const navBillingBtnEl = document.getElementById('navBillingBtn');
            if (navBillingBtnEl) navBillingBtnEl.click();
        } else if (navDashboardBtn) {
            navDashboardBtn.click();
        }
    };

    window.openCustomerProfile = async function (customerId) {
        closeAiDrawer();
        if (!customers || customers.length === 0) {
            await fetchCustomers();
        }
        openCustomerKhaata(customerId);
    };

    window.sendWhatsAppSlip = function (phone, name, totalDue) {
        if (!phone) {
            alert('❌ Customer phone number is not available.');
            return;
        }
        const cleanPhone = phone.toString().replace(/[^0-9]/g, '').slice(-10);
        if (!cleanPhone || cleanPhone.length < 10) {
            alert('❌ Valid 10-digit mobile number not found.');
            return;
        }
        const customerName = name || 'Customer';
        const formattedDue = '₹' + Math.round(Number(totalDue) || 0).toLocaleString('en-IN');
        const text = `Namaste ${customerName} ji,\nLJS Jewellers se aapka current girvi hisab update:\nTotal Baki (Principal + Byaj): ${formattedDue}.\nKripya samay par jama karein.\nDhanyawad,\nLJS Jewellers`;
        const url = `https://wa.me/91${cleanPhone}?text=${encodeURIComponent(text)}`;
        window.open(url, '_blank');
    };

    window.handleAiFormSubmit = async function () {
        if (!aiPromptInput) return;
        const prompt = aiPromptInput.value.trim();
        if (!prompt) return;

        appendUserMessage(prompt);
        aiPromptInput.value = '';
        if (aiVoiceStatus) aiVoiceStatus.style.display = 'none';

        const loader = appendBotLoading();

        try {
            const response = await fetch('/api/admin/assistant', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ prompt })
            });

            if (loader && loader.parentElement) {
                loader.parentElement.removeChild(loader);
            }

            if (!response.ok) {
                throw new Error('Server error from AI Assistant');
            }

            const data = await response.json();
            appendBotResponse(data);
        } catch (err) {
            console.error('Error in AI Assistant request:', err);
            if (loader && loader.parentElement) {
                loader.parentElement.removeChild(loader);
            }
            appendBotResponse({
                success: false,
                summary: '❌ **Kshama karein!** Hisab nikalte waqt server connect nahi ho paya. Kripya dobara koshish karein.'
            });
        }
    };

    // Voice Speech Recognition (Speech-to-Text)
    const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
    let recognition = null;
    let isRecording = false;

    if (SpeechRecognition && aiVoiceBtn) {
        recognition = new SpeechRecognition();
        recognition.continuous = false;
        recognition.interimResults = false;
        recognition.lang = 'hi-IN'; // Supports Hindi + Indian English

        recognition.onstart = () => {
            isRecording = true;
            aiVoiceBtn.classList.add('recording');
            if (aiVoiceStatus) aiVoiceStatus.style.display = 'flex';
        };

        recognition.onresult = (event) => {
            const transcript = event.results[0][0].transcript;
            if (transcript && aiPromptInput) {
                aiPromptInput.value = transcript;
                window.handleAiFormSubmit();
            }
        };

        recognition.onerror = (event) => {
            console.warn('Speech recognition error:', event.error);
            isRecording = false;
            aiVoiceBtn.classList.remove('recording');
            if (aiVoiceStatus) aiVoiceStatus.style.display = 'none';
        };

        recognition.onend = () => {
            isRecording = false;
            aiVoiceBtn.classList.remove('recording');
            if (aiVoiceStatus) aiVoiceStatus.style.display = 'none';
        };

        aiVoiceBtn.addEventListener('click', () => {
            if (isRecording) {
                recognition.stop();
            } else {
                try {
                    recognition.start();
                } catch (e) {
                    console.error('Mic start error:', e);
                }
            }
        });
    } else if (aiVoiceBtn) {
        aiVoiceBtn.title = 'Voice recognition is not supported on this browser';
        aiVoiceBtn.style.opacity = '0.5';
    }

    // ========================================================
    // JEWELLERY BILLING & INVOICING ENGINE (GST & NORMAL)
    // ========================================================

    let allBillsList = [];
    let currentBillsFilter = 'all';
    let currentPreviewBill = null;

    // Helper: Number to Words in Indian Rupees
    function numberToWordsINR(num) {
        const a = ['', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten', 'Eleven', 'Twelve', 'Thirteen', 'Fourteen', 'Fifteen', 'Sixteen', 'Seventeen', 'Eighteen', 'Nineteen'];
        const b = ['', '', 'Twenty', 'Thirty', 'Forty', 'Fifty', 'Sixty', 'Seventy', 'Eighty', 'Ninety'];

        num = Math.floor(Math.abs(Number(num) || 0));
        if (num === 0) return 'Rupees Zero Only';

        function convertGroup(n) {
            let str = '';
            if (n >= 100) {
                str += a[Math.floor(n / 100)] + ' Hundred ';
                n %= 100;
            }
            if (n >= 20) {
                str += b[Math.floor(n / 10)] + ' ' + a[n % 10] + ' ';
            } else if (n > 0) {
                str += a[n] + ' ';
            }
            return str.trim();
        }

        let crore = Math.floor(num / 10000000);
        num %= 10000000;
        let lakh = Math.floor(num / 100000);
        num %= 100000;
        let thousand = Math.floor(num / 1000);
        num %= 1000;
        let remainder = num;

        let res = '';
        if (crore > 0) res += convertGroup(crore) + ' Crore ';
        if (lakh > 0) res += convertGroup(lakh) + ' Lakh ';
        if (thousand > 0) res += convertGroup(thousand) + ' Thousand ';
        if (remainder > 0) res += convertGroup(remainder) + ' ';

        return 'Rupees ' + res.trim() + ' Only';
    }

    // Format INR Currency
    function formatINR(val) {
        return '₹' + Math.round(Number(val || 0)).toLocaleString('en-IN');
    }

    // 1. Fetch Bills from Server
    window.fetchBills = async function () {
        try {
            const res = await fetch('/api/bills');
            if (!res.ok) throw new Error('Failed to fetch bills');
            const data = await res.json();
            allBillsList = (data && data.bills) ? data.bills : [];

            // Update KPI Displays
            const totalCount = allBillsList.length;
            let totalTurnover = 0;
            let totalGstSales = 0;
            let totalGstTax = 0;
            let totalNormalSales = 0;
            let totalNormalCount = 0;

            allBillsList.forEach(b => {
                const grand = Number(b.grand_total || 0);
                totalTurnover += grand;
                if ((b.bill_type || '').toLowerCase() === 'gst') {
                    totalGstSales += grand;
                    totalGstTax += Number(b.total_gst || 0);
                } else {
                    totalNormalSales += grand;
                    totalNormalCount++;
                }
            });

            const countEl = document.getElementById('billCountDisplay');
            const turnEl = document.getElementById('billTurnoverDisplay');
            const gstEl = document.getElementById('billGstDisplay');
            const gstTaxEl = document.getElementById('billGstTaxDisplay');
            const normEl = document.getElementById('billNormalDisplay');
            const normCountEl = document.getElementById('billNormalCountDisplay');
            const badgeCountEl = document.getElementById('billsBadgeCount');

            if (countEl) countEl.textContent = totalCount;
            if (turnEl) turnEl.textContent = formatINR(totalTurnover);
            if (gstEl) gstEl.textContent = formatINR(totalGstSales);
            if (gstTaxEl) gstTaxEl.textContent = `GST Collected: ${formatINR(totalGstTax)}`;
            if (normEl) normEl.textContent = formatINR(totalNormalSales);
            if (normCountEl) normCountEl.textContent = `${totalNormalCount} Retail Bills`;
            if (badgeCountEl) badgeCountEl.textContent = `${totalCount} Records`;

            // Populate Customer Names Datalist for fast auto-complete
            populateCustomerDatalist();

            window.renderBillsTable();
        } catch (err) {
            console.error('Error in fetchBills:', err);
        }
    };

    function populateCustomerDatalist() {
        const datalist = document.getElementById('existingCustomerNamesDatalist');
        if (!datalist) return;
        datalist.innerHTML = '';
        if (Array.isArray(customers)) {
            customers.forEach(c => {
                const opt = document.createElement('option');
                opt.value = c.name;
                opt.label = `📞 ${c.phone || ''}`;
                datalist.appendChild(opt);
            });
        }
    }

    // Auto-fill phone & address when customer name is chosen
    const billCustNameInput = document.getElementById('billCustName');
    if (billCustNameInput) {
        billCustNameInput.addEventListener('input', (e) => {
            const val = e.target.value.trim().toLowerCase();
            if (!val || !Array.isArray(customers)) return;
            const match = customers.find(c => (c.name || '').toLowerCase() === val);
            if (match) {
                const phoneInput = document.getElementById('billCustPhone');
                const addrInput = document.getElementById('billCustAddress');
                if (phoneInput && match.phone) phoneInput.value = match.phone;
                if (addrInput && match.address) addrInput.value = match.address;
            }
        });
    }

    // 2. Render Bills Table
    window.renderBillsTable = function () {
        const tbody = document.getElementById('billingTableBody');
        const emptyState = document.getElementById('billingEmptyState');
        if (!tbody) return;

        const searchInput = document.getElementById('billingSearchInput');
        const searchTerm = searchInput ? searchInput.value.toLowerCase().trim() : '';

        let filtered = allBillsList.filter(b => {
            // Type filter
            if (currentBillsFilter === 'gst' && (b.bill_type || '').toLowerCase() !== 'gst') return false;
            if (currentBillsFilter === 'normal' && (b.bill_type || '').toLowerCase() !== 'normal') return false;

            // Search filter
            if (searchTerm) {
                const matchNo = (b.bill_no || '').toLowerCase().includes(searchTerm);
                const matchName = (b.customer_name || '').toLowerCase().includes(searchTerm);
                const matchPhone = (b.customer_phone || '').includes(searchTerm);
                return matchNo || matchName || matchPhone;
            }
            return true;
        });

        if (filtered.length === 0) {
            tbody.innerHTML = '';
            if (emptyState) emptyState.style.display = 'block';
            return;
        }

        if (emptyState) emptyState.style.display = 'none';

        tbody.innerHTML = filtered.map(b => {
            const isGst = (b.bill_type || '').toLowerCase() === 'gst';
            const badgeClass = isGst ? 'badge-gst' : 'badge-normal';
            const badgeLabel = isGst ? '🏛️ GST (3%)' : '📄 Retail Memo';

            // Items summary
            const items = Array.isArray(b.items) ? b.items : [];
            const itemsCount = items.length;
            const itemsSummaryText = items.map(it => `${it.item_name || 'Item'} (${it.net_weight || it.gross_weight || 0}g)`).slice(0, 2).join(', ') + (itemsCount > 2 ? ` +${itemsCount - 2} more` : '');

            // Formatted date
            let dateStr = b.bill_date || '';
            try {
                if (dateStr) {
                    const d = new Date(dateStr);
                    dateStr = d.toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' });
                }
            } catch(e){}

            return `
                <tr>
                    <td>
                        <strong style="color: #0f172a; font-size: 0.92rem;">${b.bill_no || '-'}</strong>
                        <div style="margin-top: 0.25rem;">
                            <span class="${badgeClass}">${badgeLabel}</span>
                        </div>
                    </td>
                    <td style="color: #475569; font-weight: 600; font-size: 0.85rem;">
                        ${dateStr}
                    </td>
                    <td>
                        <strong style="color: #0f172a; font-size: 0.95rem;">${b.customer_name || 'Walk-in Customer'}</strong>
                        <div style="font-size: 0.82rem; color: #475569;">📞 ${b.customer_phone || '-'}</div>
                        ${b.customer_address ? `<div style="font-size: 0.75rem; color: #94a3b8;">📍 ${b.customer_address}</div>` : ''}
                    </td>
                    <td style="max-width: 200px;">
                        <div style="font-size: 0.85rem; font-weight: 600; color: #334155; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;" title="${items.map(it => `${it.item_name} - ${it.net_weight}g`).join(', ')}">
                            ${itemsSummaryText || 'Jewellery'}
                        </div>
                        <div style="font-size: 0.75rem; color: #64748b;">
                            ${itemsCount} item${itemsCount > 1 ? 's' : ''}
                        </div>
                    </td>
                    <td style="font-weight: 600; color: #334155;">
                        ${formatINR(b.taxable_amount || b.subtotal || 0)}
                    </td>
                    <td style="font-weight: 700; color: ${isGst ? '#059669' : '#94a3b8'};">
                        ${isGst ? formatINR(b.total_gst || 0) : '₹0'}
                    </td>
                    <td>
                        <strong style="font-family: var(--font-serif); font-size: 1.05rem; color: #b45309;">
                            ${formatINR(b.grand_total || 0)}
                        </strong>
                    </td>
                    <td>
                        <span style="font-size: 0.82rem; font-weight: 700; color: #0f172a;">${b.payment_mode || 'Cash'}</span>
                        <div>
                            <span class="badge ${b.payment_status === 'Paid' ? 'badge-success' : (b.payment_status === 'Partial' ? 'badge-warning' : 'badge-danger')}" style="font-size: 0.72rem; padding: 0.15rem 0.5rem;">
                                ${b.payment_status || 'Paid'}
                            </span>
                        </div>
                    </td>
                    <td style="text-align: right;">
                        <div style="display: inline-flex; gap: 0.35rem; align-items: center;">
                            <button onclick='window.openPrintInvoiceModal(${JSON.stringify(b).replace(/'/g, "&apos;")})' class="btn-primary" style="padding: 0.4rem 0.75rem; font-size: 0.78rem; font-weight: 800; background: var(--gold-gradient); color: #0f172a; border-radius: var(--radius-pill); border: none; cursor: pointer;" title="View & Print Invoice">
                                👁️ View / Print
                            </button>
                            <button onclick='window.shareBillWhatsApp(${JSON.stringify(b).replace(/'/g, "&apos;")})' style="padding: 0.4rem 0.6rem; font-size: 0.82rem; background: #25D366; color: white; border: none; border-radius: 6px; cursor: pointer;" title="Share on WhatsApp">
                                📲
                            </button>
                            <button onclick="window.deleteBill(${b.id}, '${b.bill_no}')" style="padding: 0.4rem 0.55rem; font-size: 0.82rem; background: #fee2e2; color: #ef4444; border: 1px solid #fecaca; border-radius: 6px; cursor: pointer;" title="Delete Bill">
                                🗑️
                            </button>
                        </div>
                    </td>
                </tr>
            `;
        }).join('');
    };

    // 3. Filter Bills Tabs
    window.filterBillsType = function (type) {
        currentBillsFilter = type;
        const btnAll = document.getElementById('filterAllBillsBtn');
        const btnGst = document.getElementById('filterGstBillsBtn');
        const btnNorm = document.getElementById('filterNormalBillsBtn');

        [btnAll, btnGst, btnNorm].forEach(b => {
            if (b) {
                b.style.background = 'transparent';
                b.style.color = '#64748b';
                b.style.boxShadow = 'none';
            }
        });

        if (type === 'all' && btnAll) {
            btnAll.style.background = 'white';
            btnAll.style.color = '#0f172a';
            btnAll.style.boxShadow = '0 1px 3px rgba(0,0,0,0.1)';
        } else if (type === 'gst' && btnGst) {
            btnGst.style.background = 'white';
            btnGst.style.color = '#0f172a';
            btnGst.style.boxShadow = '0 1px 3px rgba(0,0,0,0.1)';
        } else if (type === 'normal' && btnNorm) {
            btnNorm.style.background = 'white';
            btnNorm.style.color = '#0f172a';
            btnNorm.style.boxShadow = '0 1px 3px rgba(0,0,0,0.1)';
        }

        window.renderBillsTable();
    };

    // Billing Search Listener
    const billingSearchInput = document.getElementById('billingSearchInput');
    if (billingSearchInput) {
        billingSearchInput.addEventListener('input', () => {
            window.renderBillsTable();
        });
    }

    // 4. Modal Open / Close Handlers
    const openCreateBillModalBtn = document.getElementById('openCreateBillModalBtn');
    const createBillModal = document.getElementById('createBillModal');
    const closeCreateBillModal = document.getElementById('closeCreateBillModal');

    window.openCreateBillModal = function () {
        if (!createBillModal) return;
        const form = document.getElementById('createBillForm');
        if (form) form.reset();

        // Default date to today
        const dateInput = document.getElementById('billDate');
        if (dateInput) dateInput.value = new Date().toISOString().split('T')[0];

        // Default to GST Bill
        window.selectBillTypeOption('gst');

        // Clear and add 1 default item row
        const container = document.getElementById('billItemsContainer');
        if (container) {
            container.innerHTML = '';
            window.addBillItemRow();
        }

        populateCustomerDatalist();
        createBillModal.style.display = 'flex';
    };

    window.closeCreateBillModal = function () {
        if (createBillModal) createBillModal.style.display = 'none';
    };

    if (openCreateBillModalBtn) openCreateBillModalBtn.onclick = window.openCreateBillModal;
    if (closeCreateBillModal) closeCreateBillModal.onclick = window.closeCreateBillModal;

    // 5. Select Bill Type (GST vs Normal)
    window.selectBillTypeOption = function (type) {
        const isGst = type === 'gst';
        const optGst = document.getElementById('optBillTypeGst');
        const optNorm = document.getElementById('optBillTypeNormal');
        const radioGst = optGst ? optGst.querySelector('input') : null;
        const radioNorm = optNorm ? optNorm.querySelector('input') : null;
        const gstBreakdownWrap = document.getElementById('billGstBreakdownWrap');

        if (optGst) optGst.classList.toggle('selected', isGst);
        if (optNorm) optNorm.classList.toggle('selected', !isGst);
        if (radioGst) radioGst.checked = isGst;
        if (radioNorm) radioNorm.checked = !isGst;

        if (gstBreakdownWrap) {
            gstBreakdownWrap.style.display = isGst ? 'block' : 'none';
        }

        window.recalculateBillSummary();
    };

    // 6. Dynamic Bill Item Rows
    let billItemRowCounter = 0;

    window.addBillItemRow = function (data = {}) {
        const container = document.getElementById('billItemsContainer');
        if (!container) return;

        billItemRowCounter++;
        const rowId = `billItemRow_${billItemRowCounter}`;

        // Get default rates from synced Daily Rates (per-gram)
        const defaultGoldRate = window.currentGoldRate || 7200;
        const defaultSilverRate = window.currentSilverRate || 92;

        const row = document.createElement('div');
        row.className = 'item-entry-row';
        row.id = rowId;

        row.innerHTML = `
            <div>
                <input type="text" class="item-name" placeholder="e.g. Gold Hallmark Chain" value="${data.item_name || ''}">
            </div>
            <div>
                <select class="item-metal" onchange="window.handleItemMetalChange('${rowId}')">
                    <option value="Gold" ${data.metal_type === 'Gold' || !data.metal_type ? 'selected' : ''}>🟡 Gold</option>
                    <option value="Silver" ${data.metal_type === 'Silver' ? 'selected' : ''}>⚪ Silver</option>
                    <option value="Diamond" ${data.metal_type === 'Diamond' ? 'selected' : ''}>💎 Diamond</option>
                    <option value="Other" ${data.metal_type === 'Other' ? 'selected' : ''}>✨ Other</option>
                </select>
            </div>
            <div>
                <select class="item-purity">
                    <option value="22K 916" ${data.purity === '22K 916' || !data.purity ? 'selected' : ''}>22K 916</option>
                    <option value="24K 999" ${data.purity === '24K 999' ? 'selected' : ''}>24K 999</option>
                    <option value="18K 750" ${data.purity === '18K 750' ? 'selected' : ''}>18K 750</option>
                    <option value="92.5 Silver" ${data.purity === '92.5 Silver' ? 'selected' : ''}>92.5 Silver</option>
                    <option value="Standard" ${data.purity === 'Standard' ? 'selected' : ''}>Standard</option>
                </select>
            </div>
            <div>
                <input type="number" step="0.01" min="0.01" class="item-gross-wt" placeholder="Gross" value="${data.gross_weight || ''}" oninput="window.handleItemGrossWeightInput('${rowId}', this.value); window.recalculateBillSummary();">
            </div>
            <div>
                <input type="number" step="0.01" class="item-net-wt" placeholder="Net Wt" value="${data.net_weight || ''}" oninput="window.recalculateBillSummary()">
            </div>
            <div>
                <input type="number" step="1" class="item-rate" placeholder="Rate/g" value="${data.rate_per_gram || defaultGoldRate}" oninput="window.recalculateBillSummary()">
            </div>
            <div>
                <input type="number" step="1" min="0" class="item-making" placeholder="Making ₹" value="${data.making_charges || 0}" oninput="window.recalculateBillSummary()">
            </div>
            <div>
                <input type="text" class="item-row-total" readonly value="₹0" style="background:#f1f5f9; font-weight:800; color:#b45309; text-align:right;">
            </div>
            <div>
                <button type="button" class="btn-remove-row" onclick="window.removeBillItemRow('${rowId}')" title="Remove Item">
                    🗑️
                </button>
            </div>
        `;

        container.appendChild(row);
        window.recalculateBillSummary();
    };

    window.handleItemGrossWeightInput = function (rowId, grossVal) {
        const row = document.getElementById(rowId);
        if (!row) return;
        const netInput = row.querySelector('.item-net-wt');
        if (netInput && !netInput.value) {
            netInput.value = grossVal;
        }
    };

    window.handleItemMetalChange = function (rowId) {
        const row = document.getElementById(rowId);
        if (!row) return;
        const metal = row.querySelector('.item-metal').value;
        const puritySelect = row.querySelector('.item-purity');
        const rateInput = row.querySelector('.item-rate');

        const defaultGoldRate = window.currentGoldRate || 7200;
        const defaultSilverRate = window.currentSilverRate || 92;

        if (metal === 'Silver') {
            if (puritySelect) puritySelect.value = '92.5 Silver';
            if (rateInput) rateInput.value = defaultSilverRate;
        } else if (metal === 'Gold') {
            if (puritySelect) puritySelect.value = '22K 916';
            if (rateInput) rateInput.value = defaultGoldRate;
        }
        window.recalculateBillSummary();
    };

    window.removeBillItemRow = function (rowId) {
        const container = document.getElementById('billItemsContainer');
        if (!container) return;
        const row = document.getElementById(rowId);
        if (row) {
            // Prevent removing if only 1 row remains
            if (container.querySelectorAll('.item-entry-row').length <= 1) {
                alert('At least one item row is required in the bill.');
                return;
            }
            row.remove();
            window.recalculateBillSummary();
        }
    };

    // 7. Live Recalculate Bill Financial Summary
    window.recalculateBillSummary = function () {
        const container = document.getElementById('billItemsContainer');
        if (!container) return;

        let subtotal = 0;
        let makingTotal = 0;

        container.querySelectorAll('.item-entry-row').forEach(row => {
            const netWt = parseFloat(row.querySelector('.item-net-wt')?.value || 0);
            const rate = parseFloat(row.querySelector('.item-rate')?.value || 0);
            const making = parseFloat(row.querySelector('.item-making')?.value || 0);

            const metalAmount = Math.round(netWt * rate * 100) / 100;
            const itemTotal = Math.round((metalAmount + making) * 100) / 100;

            const totalInput = row.querySelector('.item-row-total');
            if (totalInput) totalInput.value = formatINR(itemTotal);

            subtotal += metalAmount;
            makingTotal += making;
        });

        const discountInput = document.getElementById('billDiscountInput');
        const discountVal = Math.max(0, parseFloat(discountInput?.value || 0));

        const taxableAmount = Math.max(0, Math.round((subtotal + makingTotal - discountVal) * 100) / 100);

        // Check if GST is selected
        const optGst = document.getElementById('optBillTypeGst');
        const isGst = optGst ? optGst.classList.contains('selected') : true;

        let cgst = 0;
        let sgst = 0;
        let totalGst = 0;

        if (isGst) {
            cgst = Math.round((taxableAmount * 0.015) * 100) / 100; // 1.5%
            sgst = Math.round((taxableAmount * 0.015) * 100) / 100; // 1.5%
            totalGst = Math.round((cgst + sgst) * 100) / 100;
        }

        const unroundedGrand = taxableAmount + totalGst;
        const grandTotal = Math.round(unroundedGrand);
        const roundOff = Math.round((grandTotal - unroundedGrand) * 100) / 100;

        // Payment status & balance
        const statusSelect = document.getElementById('billPaymentStatus');
        const paidInput = document.getElementById('billPaidAmount');
        const balanceInput = document.getElementById('billBalanceAmount');

        let paid = parseFloat(paidInput?.value);
        if (isNaN(paid) || (statusSelect && statusSelect.value === 'Paid' && paidInput && !paidInput.dataset.manual)) {
            paid = grandTotal;
            if (paidInput) paidInput.value = grandTotal;
        }

        if (statusSelect && statusSelect.value === 'Credit') {
            paid = 0;
            if (paidInput) paidInput.value = 0;
        }

        const balance = Math.max(0, grandTotal - paid);
        if (balanceInput) balanceInput.value = Math.round(balance);

        // Update displays
        document.getElementById('billSubtotalDisplay').textContent = formatINR(subtotal);
        document.getElementById('billMakingDisplay').textContent = formatINR(makingTotal);
        document.getElementById('billTaxableDisplay').textContent = formatINR(taxableAmount);
        document.getElementById('billCgstDisplay').textContent = formatINR(cgst);
        document.getElementById('billSgstDisplay').textContent = formatINR(sgst);
        document.getElementById('billRoundOffDisplay').textContent = `${roundOff >= 0 ? '+' : ''}${roundOff.toFixed(2)}`;
        document.getElementById('billGrandTotalDisplay').textContent = formatINR(grandTotal);
    };

    // Flag paid input when user manually types
    const billPaidAmountInput = document.getElementById('billPaidAmount');
    if (billPaidAmountInput) {
        billPaidAmountInput.addEventListener('input', () => {
            billPaidAmountInput.dataset.manual = 'true';
        });
    }

    // 8. Submit Bill & Save to Server
    window.submitCreateBill = async function (andPrint = false) {
        console.log('[Billing] submitCreateBill called, andPrint =', andPrint);
        try {
            const custName = document.getElementById('billCustName')?.value.trim();
            const custPhone = document.getElementById('billCustPhone')?.value.trim();
            const custAddress = document.getElementById('billCustAddress')?.value.trim();
            const billDate = document.getElementById('billDate')?.value;
            const custGstin = document.getElementById('billCustGstin')?.value.trim();
            const custPan = document.getElementById('billCustPan')?.value.trim();
            const discount = parseFloat(document.getElementById('billDiscountInput')?.value || 0);
            const paymentMode = document.getElementById('billPaymentMode')?.value || 'Cash';
            const paymentStatus = document.getElementById('billPaymentStatus')?.value || 'Paid';
            const paidAmount = parseFloat(document.getElementById('billPaidAmount')?.value || 0);
            const notes = document.getElementById('billNotes')?.value.trim();

            const optGst = document.getElementById('optBillTypeGst');
            const billType = (optGst && optGst.classList.contains('selected')) ? 'gst' : 'normal';

            if (!custName) {
                alert('Please enter Customer Name.');
                return;
            }
            if (!custPhone) {
                alert('Please enter Customer Phone Number.');
                return;
            }

            // Gather item rows
            const items = [];
            const container = document.getElementById('billItemsContainer');
            const rows = container ? container.querySelectorAll('.item-entry-row') : [];

            if (rows.length === 0) {
                alert('Please add at least one item to the bill.');
                return;
            }

            for (const r of rows) {
                const itemName = r.querySelector('.item-name')?.value.trim();
                const metal = r.querySelector('.item-metal')?.value || 'Gold';
                const purity = r.querySelector('.item-purity')?.value || '22K 916';
                const grossWt = parseFloat(r.querySelector('.item-gross-wt')?.value || 0);
                const netWt = parseFloat(r.querySelector('.item-net-wt')?.value || 0);
                const rate = parseFloat(r.querySelector('.item-rate')?.value || 0);
                const making = parseFloat(r.querySelector('.item-making')?.value || 0);

                if (!itemName) {
                    alert('Please enter Item Name for all items.');
                    return;
                }
                if (netWt <= 0) {
                    alert(`Please enter valid Net Weight for item "${itemName}".`);
                    return;
                }
                if (rate <= 0) {
                    alert(`Please enter Rate per gram for item "${itemName}".`);
                    return;
                }

                items.push({
                    item_name: itemName,
                    metal_type: metal,
                    purity: purity,
                    hsn_code: '7113',
                    gross_weight: grossWt || netWt,
                    net_weight: netWt,
                    rate_per_gram: rate,
                    making_charge_type: 'fixed',
                    making_charges: making
                });
            }

            const payload = {
                bill_type: billType,
                customer_name: custName,
                customer_phone: custPhone,
                customer_address: custAddress,
                customer_gstin: custGstin,
                customer_pan: custPan,
                bill_date: billDate,
                items: items,
                discount: discount,
                payment_mode: paymentMode,
                payment_status: paymentStatus,
                paid_amount: paidAmount,
                notes: notes
            };

            const saveBtn = document.getElementById('saveBillBtn');
            const savePrintBtn = document.getElementById('saveAndPrintBillBtn');
            const saveBtnOrigText = saveBtn ? saveBtn.innerHTML : '';
            const savePrintBtnOrigText = savePrintBtn ? savePrintBtn.innerHTML : '';

            if (saveBtn) { saveBtn.disabled = true; saveBtn.innerHTML = '⏳ Saving...'; }
            if (savePrintBtn) { savePrintBtn.disabled = true; savePrintBtn.innerHTML = '⏳ Saving...'; }

            const res = await fetch('/api/bills', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });

            const data = await res.json();

            if (saveBtn) { saveBtn.disabled = false; saveBtn.innerHTML = saveBtnOrigText || '💾 Save Bill'; }
            if (savePrintBtn) { savePrintBtn.disabled = false; savePrintBtn.innerHTML = savePrintBtnOrigText || '🖨️ Save & Print Invoice'; }

            if (!res.ok || !data.success) {
                alert('❌ Error: ' + (data.error || 'Failed to save bill.'));
                return;
            }

            window.closeCreateBillModal();
            await window.fetchBills();

            if (andPrint && data.bill) {
                window.openPrintInvoiceModal(data.bill);
            } else {
                alert(`✅ ${data.message}\nBill No: ${data.bill.bill_no}`);
            }
        } catch (err) {
            console.error('Error submitting bill:', err);
            const saveBtn2 = document.getElementById('saveBillBtn');
            const savePrintBtn2 = document.getElementById('saveAndPrintBillBtn');
            if (saveBtn2) { saveBtn2.disabled = false; saveBtn2.innerHTML = '💾 Save Bill'; }
            if (savePrintBtn2) { savePrintBtn2.disabled = false; savePrintBtn2.innerHTML = '🖨️ Save & Print Invoice'; }
            alert('❌ Failed to connect to server. Please check that the server is running and try again.\n\nDetails: ' + (err.message || err));
        }
    };

    window.submitCreateBillAndPrint = function () {
        window.submitCreateBill(true);
    };

    // 9. Open Printable Royal Invoice Modal
    window.openPrintInvoiceModal = function (bill) {
        if (!bill) return;
        currentPreviewBill = bill;

        const modal = document.getElementById('printInvoiceModal');
        if (!modal) return;

        const isGst = (bill.bill_type || '').toLowerCase() === 'gst';

        // Set Headers
        document.getElementById('previewBillTypeBadge').textContent = isGst ? '🏛️ GST Tax Invoice' : '📄 Retail Cash Memo';
        document.getElementById('previewBillTypeBadge').className = isGst ? 'badge-gst' : 'badge-normal';
        document.getElementById('invoiceHeaderDocTitle').textContent = isGst ? 'TAX INVOICE' : 'RETAIL CASH MEMO';
        document.getElementById('invOriginalDuplicateBadge').textContent = isGst ? 'Original for Recipient (GST)' : 'Retail Estimate Memo';

        document.getElementById('invNoDisplay').textContent = bill.bill_no || '-';

        // Date & Time
        let formattedDate = bill.bill_date || '';
        try {
            if (formattedDate) {
                const d = new Date(formattedDate);
                formattedDate = d.toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' });
            }
        } catch(e){}
        document.getElementById('invDateDisplay').textContent = formattedDate;

        let formattedTime = '12:00 PM';
        try {
            if (bill.created_at) {
                const t = new Date(bill.created_at);
                formattedTime = t.toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', hour12: true });
            }
        } catch(e){}
        document.getElementById('invTimeDisplay').textContent = formattedTime;

        // Customer details
        document.getElementById('invCustomerName').textContent = bill.customer_name || 'Valued Customer';
        document.getElementById('invCustomerPhone').textContent = `📞 +91 ${bill.customer_phone || ''}`;
        document.getElementById('invCustomerAddress').textContent = bill.customer_address ? `📍 ${bill.customer_address}` : 'Kumher, Deeg (Rajasthan)';
        document.getElementById('invCustomerGstin').textContent = bill.customer_gstin || '-';
        document.getElementById('invCustomerPan').textContent = bill.customer_pan || '-';

        // Items table
        const items = Array.isArray(bill.items) ? bill.items : [];
        const tbody = document.getElementById('invoiceTableBody');
        if (tbody) {
            tbody.innerHTML = items.map((it, idx) => `
                <tr>
                    <td style="text-align: center; color: #64748b;">${idx + 1}</td>
                    <td>
                        <strong style="color: #0f172a;">${it.item_name || 'Jewellery'}</strong>
                        <div style="font-size: 0.72rem; color: #64748b;">${it.metal_type || 'Gold'}</div>
                    </td>
                    <td>${it.hsn_code || '7113'}</td>
                    <td><span style="font-weight: 700; color: #b45309;">${it.purity || '22K 916'}</span></td>
                    <td style="text-align: right;">${(Number(it.gross_weight) || 0).toFixed(2)}g</td>
                    <td style="text-align: right; font-weight: 700;">${(Number(it.net_weight) || 0).toFixed(2)}g</td>
                    <td style="text-align: right;">${formatINR(it.rate_per_gram || 0)}</td>
                    <td style="text-align: right;">${formatINR(it.making_charges || 0)}</td>
                    <td style="text-align: right; font-weight: 800; color: #0f172a;">${formatINR(it.item_total || 0)}</td>
                </tr>
            `).join('');
        }

        // Calculations & Financials
        document.getElementById('invSubtotalDisplay').textContent = formatINR(bill.subtotal || 0);
        document.getElementById('invMakingDisplay').textContent = formatINR(bill.making_total || 0);
        document.getElementById('invDiscountDisplay').textContent = formatINR(bill.discount || 0);
        document.getElementById('invTaxableDisplay').textContent = formatINR(bill.taxable_amount || 0);

        const gstRows = document.getElementById('invGstRowsWrap');
        if (gstRows) {
            gstRows.style.display = isGst ? 'block' : 'none';
        }
        document.getElementById('invCgstDisplay').textContent = formatINR(bill.cgst_amount || 0);
        document.getElementById('invSgstDisplay').textContent = formatINR(bill.sgst_amount || 0);
        document.getElementById('invRoundOffDisplay').textContent = `${(Number(bill.round_off) || 0) >= 0 ? '+' : ''}${(Number(bill.round_off) || 0).toFixed(2)}`;
        document.getElementById('invGrandTotalDisplay').textContent = formatINR(bill.grand_total || 0);

        // Amount in Words
        document.getElementById('invAmountInWords').textContent = numberToWordsINR(bill.grand_total || 0);

        // Payment status & mode
        document.getElementById('invPaymentModeDisplay').textContent = bill.payment_mode || 'Cash';
        document.getElementById('invPaymentStatusDisplay').textContent = bill.payment_status || 'Paid';
        document.getElementById('invPaidDisplay').textContent = formatINR(bill.paid_amount !== undefined ? bill.paid_amount : bill.grand_total);
        document.getElementById('invBalanceDisplay').textContent = formatINR(bill.balance_amount || 0);

        const notesEl = document.getElementById('invNotesDisplay');
        if (notesEl) {
            notesEl.textContent = bill.notes ? `Note: ${bill.notes}` : '';
        }

        // WhatsApp Share Button
        const waBtn = document.getElementById('invoiceWhatsAppBtn');
        if (waBtn) {
            waBtn.onclick = () => window.shareBillWhatsApp(bill);
        }

        modal.style.display = 'flex';
    };

    window.closePrintInvoiceModal = function () {
        const modal = document.getElementById('printInvoiceModal');
        if (modal) modal.style.display = 'none';
    };

    window.printInvoicePaper = function () {
        window.print();
    };

    // 10. WhatsApp Bill Share
    window.shareBillWhatsApp = function (bill) {
        if (!bill) return;
        const phone = (bill.customer_phone || '').replace(/[^0-9]/g, '');
        const items = Array.isArray(bill.items) ? bill.items : [];
        const isGst = (bill.bill_type || '').toLowerCase() === 'gst';

        let itemsText = items.map(it => `• ${it.item_name} (${it.purity}): Net Wt ${it.net_weight}g = ${formatINR(it.item_total)}`).join('\n');

        const message = `*LJS JEWELLERS - ${isGst ? 'TAX INVOICE' : 'PURCHASE BILL'}* 👑\nNear PNB (Main Market), Kumher (Deeg)\n📞 Helpline: +91 92169 53892 / +91 94147 13892\n\n*Bill No:* ${bill.bill_no}\n*Date:* ${bill.bill_date}\n*Customer:* ${bill.customer_name}\n\n*Items Purchased:*\n${itemsText}\n\n*Subtotal:* ${formatINR(bill.taxable_amount)}\n${isGst ? `*GST (3%):* ${formatINR(bill.total_gst)}\n` : ''}*Grand Total:* ${formatINR(bill.grand_total)}\n*Payment Mode:* ${bill.payment_mode || 'Cash'} (${bill.payment_status || 'Paid'})\n\nView and download your digital passbook & bills anytime 24/7 on customer portal:\nhttps://laxminarayanjwellers.vercel.app/portal\n\n_Thank you for choosing LJS Jewellers!_`;

        const waUrl = `https://wa.me/91${phone}?text=${encodeURIComponent(message)}`;
        window.open(waUrl, '_blank');
    };

    // 11. Delete Bill
    window.deleteBill = async function (id, billNo) {
        if (!confirm(`Are you sure you want to void / delete Bill ${billNo}?\nThis action cannot be undone.`)) {
            return;
        }
        try {
            const res = await fetch(`/api/bills/${id}`, { method: 'DELETE' });
            const data = await res.json();
            if (res.ok && data.success) {
                alert(`✅ Bill ${billNo} has been deleted.`);
                await window.fetchBills();
            } else {
                alert('❌ Error: ' + (data.error || 'Failed to delete bill.'));
            }
        } catch (err) {
            console.error('Error deleting bill:', err);
            alert('Failed to delete bill. Please check server connection.');
        }
    };

    // ============================================
    // 🪙 UNIFIED TOP DAILY BULLION RATES & 10 AM EMAIL
    // ============================================
    const dailyRatesModal = document.getElementById('dailyRatesModal');
    const closeDailyRatesModal = document.getElementById('closeDailyRatesModal');
    const input24k = document.getElementById('inputRate24k');
    const input22k = document.getElementById('inputRate22k');
    const input20k = document.getElementById('inputRate20k');
    const input18k = document.getElementById('inputRate18k');
    const inputSilver = document.getElementById('inputRateSilver');
    const badgeRatesUpdated = document.getElementById('ratesLastUpdatedBadge');
    const derivedCounterRatesNote = document.getElementById('derivedCounterRatesNote');
    const btnSaveRates = document.getElementById('btnSaveDailyRates');
    const btnBroadcastRates = document.getElementById('btnBroadcastRates');
    const headerLiveRatePill = document.getElementById('headerLiveRatePill');
    const hdrRate24kDisplay = document.getElementById('hdrRate24kDisplay');
    const hdrRate22kDisplay = document.getElementById('hdrRate22kDisplay');
    const hdrRate20kDisplay = document.getElementById('hdrRate20kDisplay');
    const hdrRate18kDisplay = document.getElementById('hdrRate18kDisplay');
    const hdrRateSilverDisplay = document.getElementById('hdrRateSilverDisplay');
    const hdrRateUpdatedDisplay = document.getElementById('hdrRateUpdatedDisplay');

    function updateDerivedRatesPreview(g22Per10, g24Per10, silverPerKg) {
        const goldPg = Math.round(((parseFloat(g22Per10) || parseFloat(g24Per10) || 0)) / 10);
        const silverPg = Math.round((parseFloat(silverPerKg) || 0) / 1000);
        if (goldPg > 0) window.currentGoldRate = goldPg;
        if (silverPg > 0) window.currentSilverRate = silverPg;
        if (derivedCounterRatesNote) {
            const firstSpan = derivedCounterRatesNote.querySelector('span');
            if (firstSpan) {
                firstSpan.textContent = `⚡ Auto Counter / Billing Rate: Gold ₹${goldPg.toLocaleString('en-IN')}/g • Silver ₹${silverPg.toLocaleString('en-IN')}/g`;
            }
        }
    }

    function syncHeaderRatePill(r) {
        if (!r) return;
        const g24 = parseFloat(r.gold_24k) || 0;
        const g22 = parseFloat(r.gold_22k) || 0;
        const g20 = parseFloat(r.gold_20k) || 0;
        const g18 = parseFloat(r.gold_18k) || 0;
        const sKg = parseFloat(r.silver_1kg) || ((parseFloat(r.silver_10g) || 0) * 100);

        if (hdrRate24kDisplay && g24 > 0) hdrRate24kDisplay.textContent = '₹' + Math.round(g24).toLocaleString('en-IN');
        if (hdrRate22kDisplay && g22 > 0) hdrRate22kDisplay.textContent = '₹' + Math.round(g22).toLocaleString('en-IN');
        if (hdrRate20kDisplay && g20 > 0) hdrRate20kDisplay.textContent = '₹' + Math.round(g20).toLocaleString('en-IN');
        if (hdrRate18kDisplay && g18 > 0) hdrRate18kDisplay.textContent = '₹' + Math.round(g18).toLocaleString('en-IN');
        if (hdrRateSilverDisplay && sKg > 0) hdrRateSilverDisplay.textContent = '₹' + Math.round(sKg).toLocaleString('en-IN') + '/kg';

        updateDerivedRatesPreview(g22, g24, sKg);
    }

    function openDailyRatesModal() {
        if (!dailyRatesModal) return;
        dailyRatesModal.style.display = 'flex';
        setTimeout(() => { if (input22k) input22k.focus(); }, 80);
    }

    if (headerLiveRatePill) {
        headerLiveRatePill.addEventListener('click', openDailyRatesModal);
        headerLiveRatePill.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                openDailyRatesModal();
            }
        });
    }

    if (closeDailyRatesModal && dailyRatesModal) {
        closeDailyRatesModal.onclick = () => { dailyRatesModal.style.display = 'none'; };
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            if (dailyRatesModal && dailyRatesModal.style.display === 'flex') {
                dailyRatesModal.style.display = 'none';
            }
            const ssModal = document.getElementById('shopStatusModal');
            if (ssModal && ssModal.style.display === 'flex') {
                ssModal.style.display = 'none';
            }
        }
    });

    [input24k, input22k, inputSilver].forEach(el => {
        if (el) {
            el.addEventListener('input', () => {
                updateDerivedRatesPreview(input22k?.value, input24k?.value, inputSilver?.value);
            });
        }
    });

    async function loadDailyRates() {
        try {
            const res = await fetch('/api/daily-rates');
            if (!res.ok) return;
            const data = await res.json();
            if (data && data.rates) {
                const r = data.rates;
                if (input24k) input24k.value = r.gold_24k || '';
                if (input22k) input22k.value = r.gold_22k || '';
                if (input20k) input20k.value = r.gold_20k || '';
                if (input18k) input18k.value = r.gold_18k || '';
                if (inputSilver) inputSilver.value = r.silver_1kg || '';
                syncHeaderRatePill(r);

                if (r.updated_at) {
                    const d = new Date(r.updated_at);
                    const tStr = `🕒 Updated: ${d.toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', hour12: true })}`;
                    if (badgeRatesUpdated) badgeRatesUpdated.textContent = tStr;
                    if (hdrRateUpdatedDisplay) hdrRateUpdatedDisplay.textContent = tStr;
                }
            }
        } catch (e) {
            console.error('Error loading daily rates:', e);
        }
    }

    if (btnSaveRates) {
        btnSaveRates.addEventListener('click', async () => {
            const payload = {
                gold_24k: parseFloat(input24k ? input24k.value : 0) || 0,
                gold_22k: parseFloat(input22k ? input22k.value : 0) || 0,
                gold_20k: parseFloat(input20k ? input20k.value : 0) || 0,
                gold_18k: parseFloat(input18k ? input18k.value : 0) || 0,
                silver_1kg: parseFloat(inputSilver ? inputSilver.value : 0) || 0
            };

            btnSaveRates.disabled = true;
            btnSaveRates.textContent = '⏳ Saving...';

            try {
                const res = await fetch('/api/daily-rates', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                if (res.ok && data.success) {
                    syncHeaderRatePill(data.rates || payload);
                    if (badgeRatesUpdated) badgeRatesUpdated.textContent = '🕒 Updated: Just now';
                    if (hdrRateUpdatedDisplay) hdrRateUpdatedDisplay.textContent = '🕒 Updated: Just now';
                    fetchDashboard();
                    alert('✅ Today\'s Gold & Silver rates saved successfully!');
                } else {
                    alert('❌ Failed to save rates: ' + (data.error || 'Server error'));
                }
            } catch (err) {
                console.error(err);
                alert('Connection error while saving rates.');
            } finally {
                btnSaveRates.disabled = false;
                btnSaveRates.textContent = '💾 Save Today\'s Rates';
            }
        });
    }

    if (btnBroadcastRates) {
        btnBroadcastRates.addEventListener('click', async () => {
            const r24 = input24k ? input24k.value : '';
            const r22 = input22k ? input22k.value : '';
            const r20 = input20k ? input20k.value : '';
            const r18 = input18k ? input18k.value : '';
            const rAg = inputSilver ? inputSilver.value : '';

            const confirmMsg = `📢 Broadcast Today's Rates Email to All Customers?\n\n` +
                `• 24K Pure: ₹${Number(r24||0).toLocaleString('en-IN')}\n` +
                `• 22K 916: ₹${Number(r22||0).toLocaleString('en-IN')}\n` +
                `• 20K Gold: ₹${Number(r20||0).toLocaleString('en-IN')}\n` +
                `• 18K Gold: ₹${Number(r18||0).toLocaleString('en-IN')}\n` +
                `• Silver (1kg): ₹${Number(rAg||0).toLocaleString('en-IN')}\n\n` +
                `This will send a branded morning rate update email to all registered customers. Proceed?`;

            if (!confirm(confirmMsg)) return;

            btnBroadcastRates.disabled = true;
            btnBroadcastRates.textContent = '📤 Sending Broadcast Emails...';

            try {
                // First save rates to ensure latest rates are broadcast
                const ratePayload = {
                    gold_24k: parseFloat(r24) || 0,
                    gold_22k: parseFloat(r22) || 0,
                    gold_20k: parseFloat(r20) || 0,
                    gold_18k: parseFloat(r18) || 0,
                    silver_1kg: parseFloat(rAg) || 0
                };
                await fetch('/api/daily-rates', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(ratePayload)
                });
                syncHeaderRatePill(ratePayload);
                if (badgeRatesUpdated) badgeRatesUpdated.textContent = '🕒 Updated: Just now';
                if (hdrRateUpdatedDisplay) hdrRateUpdatedDisplay.textContent = '🕒 Updated: Just now';
                fetchDashboard();

                const res = await fetch('/api/daily-rates/broadcast', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const data = await res.json();
                if (res.ok && data.success) {
                    alert(`✅ ${data.message || 'Rates email broadcast sent successfully!'}`);
                } else {
                    alert('❌ Broadcast failed: ' + (data.error || 'Server error'));
                }
            } catch (err) {
                console.error(err);
                alert('Connection error while sending broadcast.');
            } finally {
                btnBroadcastRates.disabled = false;
                btnBroadcastRates.textContent = '📢 Send Morning Rates Email to All Customers';
            }
        });
    }

    // Load rates & live shop status on initialization
    loadDailyRates();

    // ============================================
    // 🏪 LIVE DUKAN OPEN / CLOSED CONTROL & CUSTOM MESSAGE
    // ============================================
    const headerShopControl = document.getElementById('headerShopControl');
    const quickShopToggleBtn = document.getElementById('quickShopToggleBtn');
    const quickShopToggleText = document.getElementById('quickShopToggleText');
    const openShopStatusModalBtn = document.getElementById('openShopStatusModalBtn');
    const shopStatusModal = document.getElementById('shopStatusModal');
    const closeShopStatusModal = document.getElementById('closeShopStatusModal');
    const btnCancelShopStatus = document.getElementById('btnCancelShopStatus');
    const modalSetOpenBtn = document.getElementById('modalSetOpenBtn');
    const modalSetClosedBtn = document.getElementById('modalSetClosedBtn');
    const inputShopCustomMsg = document.getElementById('inputShopCustomMsg');
    const inputShopMonSatHours = document.getElementById('inputShopMonSatHours');
    const inputShopSunHours = document.getElementById('inputShopSunHours');
    const shopStatusUpdatedBadge = document.getElementById('shopStatusUpdatedBadge');
    const shopModalLivePreview = document.getElementById('shopModalLivePreview');
    const btnSaveShopStatus = document.getElementById('btnSaveShopStatus');
    const shopMsgPresetChips = document.getElementById('shopMsgPresetChips');

    let adminShopState = {
        is_open: true,
        custom_message: '',
        mon_sat_hours: '09:00 AM - 08:00 PM',
        sunday_hours: '09:00 AM - 07:00 PM',
        updated_at: null
    };
    let modalDraftIsOpen = true;

    function renderAdminShopHeader() {
        const isOpen = Boolean(adminShopState.is_open);
        if (headerShopControl) {
            headerShopControl.classList.toggle('is-open', isOpen);
            headerShopControl.classList.toggle('is-closed', !isOpen);
        }
        if (quickShopToggleBtn) {
            quickShopToggleBtn.classList.toggle('is-open', isOpen);
            quickShopToggleBtn.classList.toggle('is-closed', !isOpen);
        }
        if (quickShopToggleText) {
            quickShopToggleText.textContent = isOpen ? 'Shop: OPEN' : 'Shop: CLOSED';
        }
        const hasMsg = Boolean((adminShopState.custom_message || '').trim());
        if (openShopStatusModalBtn) {
            openShopStatusModalBtn.classList.toggle('has-msg', hasMsg);
            openShopStatusModalBtn.textContent = hasMsg ? '💬 Note On' : '💬 Msg';
            openShopStatusModalBtn.title = hasMsg
                ? `Active Message: ${adminShopState.custom_message} (Click to edit)`
                : 'Set Custom Message & Standard Timings';
        }
    }

    function updateShopModalPreview() {
        if (modalSetOpenBtn) {
            modalSetOpenBtn.classList.toggle('active-open', modalDraftIsOpen);
            modalSetOpenBtn.classList.remove('active-closed');
        }
        if (modalSetClosedBtn) {
            modalSetClosedBtn.classList.toggle('active-closed', !modalDraftIsOpen);
            modalSetClosedBtn.classList.remove('active-open');
        }
        const msg = (inputShopCustomMsg ? inputShopCustomMsg.value : '').trim();
        const hours = (inputShopMonSatHours ? inputShopMonSatHours.value : '').trim() || '09:00 AM - 08:00 PM';
        if (shopModalLivePreview) {
            if (modalDraftIsOpen) {
                shopModalLivePreview.style.background = '#ecfdf5';
                shopModalLivePreview.style.border = '1px solid #10b981';
                shopModalLivePreview.style.color = '#065f46';
                shopModalLivePreview.innerHTML = `<span>🟢 Customer Preview: <strong>Dukan Abhi Khuli Hai (OPEN)</strong> • ${escapeHtml(hours)}${msg ? ` — "${escapeHtml(msg)}"` : ''}</span>`;
            } else {
                shopModalLivePreview.style.background = '#fef2f2';
                shopModalLivePreview.style.border = '1px solid #ef4444';
                shopModalLivePreview.style.color = '#991b1b';
                shopModalLivePreview.innerHTML = `<span>🔴 Customer Preview: <strong>Dukan Abhi Band Hai (CLOSED)</strong>${msg ? ` — "${escapeHtml(msg)}"` : ` • Standard: ${escapeHtml(hours)}`}</span>`;
            }
        }
    }

    async function loadShopStatus() {
        try {
            const res = await fetch('/api/shop-status');
            if (!res.ok) return;
            const data = await res.json();
            if (data && data.status) {
                adminShopState = Object.assign(adminShopState, data.status);
                renderAdminShopHeader();
                if (shopStatusUpdatedBadge && adminShopState.updated_at) {
                    const d = new Date(adminShopState.updated_at);
                    shopStatusUpdatedBadge.textContent = `🕒 ${d.toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', hour12: true })}`;
                } else if (shopStatusUpdatedBadge) {
                    shopStatusUpdatedBadge.textContent = '🕒 Default Schedule';
                }
            }
        } catch (err) {
            console.error('Error loading shop status:', err);
        }
    }

    async function persistShopStatus(payload, silentAlert = false) {
        const res = await fetch('/api/shop-status', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
            throw new Error(data.error || 'Failed to save shop status');
        }
        adminShopState = Object.assign(adminShopState, data.status);
        renderAdminShopHeader();
        if (shopStatusUpdatedBadge && adminShopState.updated_at) {
            const d = new Date(adminShopState.updated_at);
            shopStatusUpdatedBadge.textContent = `🕒 Updated: ${d.toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', hour12: true })}`;
        }
        if (!silentAlert) {
            alert(adminShopState.is_open ? '🟢 Shop status saved: OPEN (Customers ko Khuli dikhegi)!' : '🔴 Shop status saved: CLOSED (Customers ko Band dikhegi)!');
        }
    }

    if (quickShopToggleBtn) {
        quickShopToggleBtn.addEventListener('click', async () => {
            const nextIsOpen = !Boolean(adminShopState.is_open);
            // When flipping CLOSED -> OPEN via 1-click button, clear old closure note automatically
            const nextMsg = nextIsOpen ? '' : (adminShopState.custom_message || '');
            quickShopToggleBtn.disabled = true;
            if (quickShopToggleText) quickShopToggleText.textContent = 'Saving...';
            try {
                await persistShopStatus({
                    is_open: nextIsOpen,
                    custom_message: nextMsg,
                    mon_sat_hours: adminShopState.mon_sat_hours,
                    sunday_hours: adminShopState.sunday_hours
                }, true);
            } catch (err) {
                alert('❌ Failed to update shop status.');
                renderAdminShopHeader();
            } finally {
                quickShopToggleBtn.disabled = false;
            }
        });
    }

    function openShopStatusModal() {
        if (!shopStatusModal) return;
        modalDraftIsOpen = Boolean(adminShopState.is_open);
        if (inputShopCustomMsg) inputShopCustomMsg.value = adminShopState.custom_message || '';
        if (inputShopMonSatHours) inputShopMonSatHours.value = adminShopState.mon_sat_hours || '09:00 AM - 08:00 PM';
        if (inputShopSunHours) inputShopSunHours.value = adminShopState.sunday_hours || '09:00 AM - 07:00 PM';
        updateShopModalPreview();
        shopStatusModal.style.display = 'flex';
    }

    if (openShopStatusModalBtn) openShopStatusModalBtn.addEventListener('click', openShopStatusModal);
    if (closeShopStatusModal && shopStatusModal) closeShopStatusModal.onclick = () => { shopStatusModal.style.display = 'none'; };
    if (btnCancelShopStatus && shopStatusModal) btnCancelShopStatus.onclick = () => { shopStatusModal.style.display = 'none'; };

    if (modalSetOpenBtn) {
        modalSetOpenBtn.addEventListener('click', () => {
            modalDraftIsOpen = true;
            updateShopModalPreview();
        });
    }
    if (modalSetClosedBtn) {
        modalSetClosedBtn.addEventListener('click', () => {
            modalDraftIsOpen = false;
            updateShopModalPreview();
        });
    }
    if (inputShopCustomMsg) inputShopCustomMsg.addEventListener('input', updateShopModalPreview);
    if (inputShopMonSatHours) inputShopMonSatHours.addEventListener('input', updateShopModalPreview);
    if (shopMsgPresetChips) {
        shopMsgPresetChips.querySelectorAll('.shop-msg-chip').forEach(chip => {
            chip.addEventListener('click', () => {
                if (inputShopCustomMsg) inputShopCustomMsg.value = chip.dataset.msg || '';
                updateShopModalPreview();
            });
        });
    }

    if (btnSaveShopStatus) {
        btnSaveShopStatus.addEventListener('click', async () => {
            btnSaveShopStatus.disabled = true;
            btnSaveShopStatus.textContent = '⏳ Saving...';
            try {
                await persistShopStatus({
                    is_open: modalDraftIsOpen,
                    custom_message: inputShopCustomMsg ? inputShopCustomMsg.value : '',
                    mon_sat_hours: inputShopMonSatHours ? inputShopMonSatHours.value : '09:00 AM - 08:00 PM',
                    sunday_hours: inputShopSunHours ? inputShopSunHours.value : '09:00 AM - 07:00 PM'
                }, false);
                if (shopStatusModal) shopStatusModal.style.display = 'none';
            } catch (err) {
                alert('❌ Error: ' + (err.message || 'Could not save shop status.'));
            } finally {
                btnSaveShopStatus.disabled = false;
                btnSaveShopStatus.textContent = '💾 Save Shop Status';
            }
        });
    }

    loadShopStatus();

    // ============================================
    // 💳 GLOBAL ONLINE PAYMENT CONTROL (OFF / TRUSTED / ALL)
    // ============================================
    window.onlinePaySettings = {
        mode: 'off',
        max_online_amount: 0,
        trusted_customer_ids: [],
        upi_id: '9216953892-2@ybl'
    };
    const openOnlinePayControlBtn = document.getElementById('openOnlinePayControlBtn');
    const onlinePayControlModal = document.getElementById('onlinePayControlModal');
    const closeOnlinePayControlModal = document.getElementById('closeOnlinePayControlModal');
    const btnCancelOnlinePayControl = document.getElementById('btnCancelOnlinePayControl');
    const btnSaveOnlinePayControl = document.getElementById('btnSaveOnlinePayControl');
    const inputMaxOnlineAmount = document.getElementById('inputMaxOnlineAmount');
    const inputShopUpiId = document.getElementById('inputShopUpiId');
    const trustedCountSummary = document.getElementById('trustedCountSummary');
    let draftOnlineMode = 'off';

    function renderOnlinePayHeaderPill() {
        const s = window.onlinePaySettings || { mode: 'off', trusted_customer_ids: [] };
        if (openOnlinePayControlBtn) {
            openOnlinePayControlBtn.classList.remove('mode-off', 'mode-trusted', 'mode-all');
            if (s.mode === 'all') {
                openOnlinePayControlBtn.classList.add('mode-all');
                openOnlinePayControlBtn.textContent = '🟢 Pay: All ON';
            } else if (s.mode === 'trusted') {
                openOnlinePayControlBtn.classList.add('mode-trusted');
                openOnlinePayControlBtn.textContent = `🟡 Pay: Trusted (${(s.trusted_customer_ids || []).length})`;
            } else {
                openOnlinePayControlBtn.classList.add('mode-off');
                openOnlinePayControlBtn.textContent = '🔴 Online Pay: OFF';
            }
        }
        if (trustedCountSummary) {
            const cnt = (s.trusted_customer_ids || []).length;
            trustedCountSummary.textContent = `👥 Trusted Customers Allowed: ${cnt} (Customer Khaata mein jakar kisi ko bhi ON/OFF karein)`;
        }
    }
    window.renderOnlinePayHeaderPill = renderOnlinePayHeaderPill;

    function highlightOnlineModeButtons() {
        document.querySelectorAll('#onlinePayControlModal .online-mode-option').forEach(btn => {
            btn.classList.remove('active-off', 'active-trusted', 'active-all');
            if (btn.dataset.mode === draftOnlineMode) {
                btn.classList.add(`active-${draftOnlineMode}`);
            }
        });
    }

    async function loadOnlinePaySettings() {
        try {
            const res = await fetch('/api/online-pay-settings');
            if (!res.ok) return;
            const data = await res.json();
            if (data && data.settings) {
                window.onlinePaySettings = data.settings;
                renderOnlinePayHeaderPill();
            }
        } catch (e) {
            console.error('Error loading online pay settings:', e);
        }
    }

    if (openOnlinePayControlBtn && onlinePayControlModal) {
        openOnlinePayControlBtn.addEventListener('click', () => {
            const s = window.onlinePaySettings || {};
            draftOnlineMode = s.mode || 'off';
            if (inputMaxOnlineAmount) inputMaxOnlineAmount.value = s.max_online_amount || 0;
            if (inputShopUpiId) inputShopUpiId.value = s.upi_id || '9216953892-2@ybl';
            renderOnlinePayHeaderPill();
            highlightOnlineModeButtons();
            onlinePayControlModal.style.display = 'flex';
        });
    }
    if (closeOnlinePayControlModal && onlinePayControlModal) {
        closeOnlinePayControlModal.onclick = () => { onlinePayControlModal.style.display = 'none'; };
    }
    if (btnCancelOnlinePayControl && onlinePayControlModal) {
        btnCancelOnlinePayControl.onclick = () => { onlinePayControlModal.style.display = 'none'; };
    }
    document.querySelectorAll('#onlinePayControlModal .online-mode-option').forEach(btn => {
        btn.addEventListener('click', () => {
            draftOnlineMode = btn.dataset.mode || 'off';
            highlightOnlineModeButtons();
        });
    });

    if (btnSaveOnlinePayControl) {
        btnSaveOnlinePayControl.addEventListener('click', async () => {
            btnSaveOnlinePayControl.disabled = true;
            btnSaveOnlinePayControl.textContent = '⏳ Saving...';
            try {
                const res = await fetch('/api/online-pay-settings', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        mode: draftOnlineMode,
                        max_online_amount: parseFloat(inputMaxOnlineAmount ? inputMaxOnlineAmount.value : 0) || 0,
                        upi_id: (inputShopUpiId ? inputShopUpiId.value : '').trim()
                    })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.error || 'Failed');
                window.onlinePaySettings = data.settings;
                renderOnlinePayHeaderPill();
                if (onlinePayControlModal) onlinePayControlModal.style.display = 'none';
                const label = draftOnlineMode === 'all' ? '🟢 Sabke Liye ON' : (draftOnlineMode === 'trusted' ? '🟡 Trusted Customers Only' : '🔴 OFF (Sabke Liye Band)');
                alert(`✅ Online Payment Mode Updated: ${label}`);
            } catch (err) {
                alert('❌ Failed to save online payment settings.');
            } finally {
                btnSaveOnlinePayControl.disabled = false;
                btnSaveOnlinePayControl.textContent = '💾 Save Online Pay Control';
            }
        });
    }

    loadOnlinePaySettings();

    // =========================================================
    // GLOBAL CUSTOMER PORTAL ACCESS CONTROL (OFF / SELECTED / ALL)
    // =========================================================
    window.portalAccessSettings = { mode: 'all', allowed_customer_ids: [], blocked_customer_ids: [] };
    const openPortalAccessControlBtn = document.getElementById('openPortalAccessControlBtn');
    const portalAccessControlModal = document.getElementById('portalAccessControlModal');
    const closePortalAccessControlModal = document.getElementById('closePortalAccessControlModal');
    const btnCancelPortalAccessControl = document.getElementById('btnCancelPortalAccessControl');
    const btnSavePortalAccessControl = document.getElementById('btnSavePortalAccessControl');
    const portalAccessCountSummary = document.getElementById('portalAccessCountSummary');
    let draftPortalMode = 'all';

    function renderPortalAccessHeaderPill() {
        const s = window.portalAccessSettings || { mode: 'all', allowed_customer_ids: [], blocked_customer_ids: [] };
        const allowedCnt = (s.allowed_customer_ids || []).length;
        const blockedCnt = (s.blocked_customer_ids || []).length;
        if (openPortalAccessControlBtn) {
            openPortalAccessControlBtn.classList.remove('mode-off', 'mode-trusted', 'mode-all');
            if (s.mode === 'off') {
                openPortalAccessControlBtn.classList.add('mode-off');
                openPortalAccessControlBtn.textContent = '🔴 Portal: OFF';
            } else if (s.mode === 'selected') {
                openPortalAccessControlBtn.classList.add('mode-trusted');
                openPortalAccessControlBtn.textContent = `🟡 Portal: Selected (${allowedCnt})`;
            } else {
                openPortalAccessControlBtn.classList.add('mode-all');
                openPortalAccessControlBtn.textContent = blockedCnt > 0 ? `🟢 Portal: All (${blockedCnt} Off)` : '🟢 Portal: All ON';
            }
        }
        if (portalAccessCountSummary) {
            portalAccessCountSummary.textContent = `👥 Allowed (Whitelist): ${allowedCnt}  |  🚫 Blocked: ${blockedCnt} (Customer Khaata mein jakar kisi ko bhi ON/OFF karein)`;
        }
    }
    window.renderPortalAccessHeaderPill = renderPortalAccessHeaderPill;

    function highlightPortalModeButtons() {
        document.querySelectorAll('#portalAccessControlModal .online-mode-option').forEach(btn => {
            btn.classList.remove('active-off', 'active-trusted', 'active-all');
            const m = btn.dataset.portalMode;
            if (m === draftPortalMode) {
                const cls = m === 'selected' ? 'active-trusted' : `active-${m}`;
                btn.classList.add(cls);
            }
        });
    }

    async function loadPortalAccessSettings() {
        try {
            const res = await fetch('/api/portal-access-settings');
            if (!res.ok) return;
            const data = await res.json();
            if (data && data.settings) {
                window.portalAccessSettings = data.settings;
                renderPortalAccessHeaderPill();
            }
        } catch (e) {
            console.error('Error loading portal access settings:', e);
        }
    }

    if (openPortalAccessControlBtn && portalAccessControlModal) {
        openPortalAccessControlBtn.addEventListener('click', () => {
            const s = window.portalAccessSettings || {};
            draftPortalMode = s.mode || 'all';
            renderPortalAccessHeaderPill();
            highlightPortalModeButtons();
            portalAccessControlModal.style.display = 'flex';
        });
    }
    if (closePortalAccessControlModal && portalAccessControlModal) {
        closePortalAccessControlModal.onclick = () => { portalAccessControlModal.style.display = 'none'; };
    }
    if (btnCancelPortalAccessControl && portalAccessControlModal) {
        btnCancelPortalAccessControl.onclick = () => { portalAccessControlModal.style.display = 'none'; };
    }
    document.querySelectorAll('#portalAccessControlModal .online-mode-option').forEach(btn => {
        btn.addEventListener('click', () => {
            draftPortalMode = btn.dataset.portalMode || 'all';
            highlightPortalModeButtons();
        });
    });

    if (btnSavePortalAccessControl) {
        btnSavePortalAccessControl.addEventListener('click', async () => {
            btnSavePortalAccessControl.disabled = true;
            btnSavePortalAccessControl.textContent = '⏳ Saving...';
            try {
                const res = await fetch('/api/portal-access-settings', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ mode: draftPortalMode })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.error || 'Failed');
                window.portalAccessSettings = data.settings;
                renderPortalAccessHeaderPill();
                if (portalAccessControlModal) portalAccessControlModal.style.display = 'none';
                const label = draftPortalMode === 'all' ? '🟢 Sabke Liye ON' : (draftPortalMode === 'selected' ? '🟡 Sirf Selected Customers (Whitelist)' : '🔴 OFF (Sabke Liye Band)');
                alert(`✅ Customer Portal Access Updated: ${label}`);
            } catch (err) {
                alert('❌ Failed to save portal access settings.');
            } finally {
                btnSavePortalAccessControl.disabled = false;
                btnSavePortalAccessControl.textContent = '💾 Save Portal Control';
            }
        });
    }

    loadPortalAccessSettings();

    // Auto-switch to tab if specified in URL Hash or Query Param (e.g. admin.html#billing or ?tab=billing)
    const initialUrlHash = (window.location.hash || '').toLowerCase();
    const urlParams = new URLSearchParams(window.location.search);
    const initialTab = (urlParams.get('tab') || initialUrlHash.replace('#', '')).toLowerCase();

    if (initialTab === 'billing' || initialTab === 'invoices' || initialTab === 'bill') {
        setTimeout(() => {
            if (navBillingBtn) {
                navBillingBtn.click();
                if (typeof scrollTabIntoView === 'function') scrollTabIntoView(navBillingBtn);
            }
        }, 150);
    } else if (initialTab === 'rokad') {
        setTimeout(() => {
            if (navRokadBtn) {
                navRokadBtn.click();
                if (typeof scrollTabIntoView === 'function') scrollTabIntoView(navRokadBtn);
            }
        }, 150);
    } else if (initialTab === 'analytics') {
        setTimeout(() => {
            if (navAnalyticsBtn) {
                navAnalyticsBtn.click();
                if (typeof scrollTabIntoView === 'function') scrollTabIntoView(navAnalyticsBtn);
            }
        }, 150);
    }
});
