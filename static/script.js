
// DEEPSHIELD AI - FORENSIC INTERACTION ENGINE

const f = document.getElementById('file');
const go = document.getElementById('go');
const drop = document.getElementById('drop');
const chooseBtn = document.getElementById('choose');
const nameDiv = document.getElementById('name');
const statusDiv = document.getElementById('status');
const loadDiv = document.getElementById('load');
const resultsSec = document.getElementById('results');

const MAX_UPLOAD_BYTES = 16 * 1024 * 1024;
const ALLOWED_EXTS = new Set(['png', 'jpg', 'jpeg', 'webp']);
const ANALYSIS_TIMEOUT = 10 * 60 * 1000;

// Check required HTML elements
if (!f || !go || !drop || !chooseBtn || !nameDiv ||
    !statusDiv || !loadDiv || !resultsSec) {
    console.error('DeepShield: Required HTML elements are missing.');
}

// File validation
function handleSelectedFile(file) {
    if (!file) return;

    const ext = file.name.includes('.')
        ? file.name.split('.').pop().toLowerCase()
        : '';

    if (!ALLOWED_EXTS.has(ext)) {
        f.value = '';
        nameDiv.textContent = '';
        go.disabled = true;
        statusDiv.textContent =
            'Unsupported format. Allowed formats: PNG, JPG, JPEG, WEBP.';
        return;
    }

    if (file.size > MAX_UPLOAD_BYTES) {
        f.value = '';
        nameDiv.textContent = '';
        go.disabled = true;
        statusDiv.textContent =
            'File exceeds the 16 MB maximum upload limit.';
        return;
    }

    statusDiv.textContent = '';
    nameDiv.textContent =
        `Selected: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    go.disabled = false;
}

// File selection
chooseBtn.onclick = () => f.click();

f.onchange = () => {
    if (f.files.length) {
        handleSelectedFile(f.files[0]);
    }
};

// Drag and drop
['dragenter', 'dragover'].forEach(evt => {
    drop.addEventListener(evt, e => {
        e.preventDefault();
        drop.classList.add('drag');
    });
});

['dragleave', 'drop'].forEach(evt => {
    drop.addEventListener(evt, e => {
        e.preventDefault();
        drop.classList.remove('drag');
    });
});

drop.addEventListener('drop', e => {
    if (e.dataTransfer.files.length) {
        f.files = e.dataTransfer.files;
        handleSelectedFile(f.files[0]);
    }
});

// HTML escaping helper
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
}[c]));

// Copy hash helper
window.copyHash = function(id) {
    const el = document.getElementById(id);
    if (!el) return;

    const text = el.textContent.trim();

    const flash = () => {
        el.style.color = '#5df0ae';
        setTimeout(() => {
            el.style.color = '';
        }, 1200);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(flash).catch(err => {
            console.error('Clipboard error:', err);
        });
    } else {
        const tmp = document.createElement('textarea');
        tmp.value = text;
        document.body.appendChild(tmp);
        tmp.select();

        try {
            document.execCommand('copy');
            flash();
        } finally {
            document.body.removeChild(tmp);
        }
    }
};

// Tri-Perspective View Tab Switcher
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.onclick = () => {
        document.querySelectorAll('.tab-btn').forEach(b =>
            b.classList.remove('active')
        );

        btn.classList.add('active');

        const view = btn.dataset.view;
        const grid = document.getElementById('tri-view');
        const cOrig = document.getElementById('card-orig');
        const cEla = document.getElementById('card-ela');
        const cNoise = document.getElementById('card-noise');

        if (!grid || !cOrig || !cEla || !cNoise) return;

        if (view === 'grid') {
            grid.style.gridTemplateColumns = '';
            cOrig.classList.remove('hidden');
            cEla.classList.remove('hidden');
            cNoise.classList.remove('hidden');
        } else {
            grid.style.gridTemplateColumns = '1fr';
            cOrig.classList.toggle('hidden', view !== 'original');
            cEla.classList.toggle('hidden', view !== 'ela');
            cNoise.classList.toggle('hidden', view !== 'noise');
        }
    };
});

// Helper to safely update text
function setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value ?? '';
}

// Helper to safely update width
function setWidth(id, value) {
    const el = document.getElementById(id);
    if (el) {
        const number = Number(value) || 0;
        el.style.width = `${Math.max(0, Math.min(100, number))}%`;
    }
}

// Run DeepShield Scan
go.onclick = async () => {
    if (!f.files.length) {
        statusDiv.textContent = 'Please select an image first.';
        return;
    }

    const selectedFile = f.files[0];
    const fd = new FormData();

    // This field name must match request.files['image'] in app.py
    fd.append('image', selectedFile);

    go.disabled = true;
    statusDiv.textContent =
        'DeepShield is analyzing your image. Please wait...';

    loadDiv.classList.remove('hidden');

    console.log('DeepShield: Sending image to Flask server...');

    const controller = new AbortController();

    const timeoutId = setTimeout(() => {
        controller.abort();
    }, ANALYSIS_TIMEOUT);

    try {
        const res = await fetch('/analyze', {
            method: 'POST',
            body: fd,
            signal: controller.signal
        });

        console.log('DeepShield: Server response:', res.status);

        const contentType = res.headers.get('content-type') || '';

        let data;

        if (contentType.includes('application/json')) {
            data = await res.json();
        } else {
            const responseText = await res.text();

            throw new Error(
                `Server returned an unexpected response (${res.status}): ${responseText.slice(0, 300)}`
            );
        }

        if (!res.ok) {
            throw new Error(
                data.error || `Server error: ${res.status}`
            );
        }

        if (!data || !data.case_id) {
            throw new Error(
                'The server response is missing the forensic case information.'
            );
        }

        console.log('DeepShield: Analysis results received:', data);

        // Show results
        resultsSec.classList.remove('hidden');

        // 1. Executive Summary
        setText('case-badge', `CASE ID: ${data.case_id}`);
        setText('disp-case-id', data.case_id);
        setText('verdict', data.verdict);

        setText(
            'risk-summary-text',
            `${data.risk_label} — Evidence analyzed at ${new Date(data.analyzed_at).toUTCString()}`
        );

        // Summary bullets
        const bulletsEl = document.getElementById('summary-bullets');

        if (bulletsEl) {
            bulletsEl.innerHTML = (data.findings_summary || [])
                .map(b => `<div class="summary-bullet">${esc(b)}</div>`)
                .join('');
        }

        // Risk score
        const scoreVal = Number(data.risk_score) || 0;

        setText('score', scoreVal);

        const ring = document.querySelector('.score-ring');

        if (ring) {
            const ringColor = scoreVal >= 70
                ? '#ff6b7a'
                : scoreVal >= 40
                    ? '#ffc857'
                    : '#5df0ae';

            ring.style.background =
                `radial-gradient(circle at center, #091523 59%, transparent 60%), conic-gradient(${ringColor} ${Math.min(100, scoreVal) * 3.6}deg, rgba(100,231,255,0.12) 0deg)`;
        }

        setText('risk', data.risk_label);

        // 2. Metrics Row
        const ai = data.ai_detection || {};

        setText(
            'ai',
            ai.ai_probability != null
                ? `${ai.ai_probability}%`
                : 'N/A'
        );

        setWidth('aibar', ai.ai_probability);

        setText(
            'aiverdict',
            `${ai.verdict || 'AI Evaluation'} • Conf ${ai.confidence || 0}%`
        );

        const forg = data.forgery_detection || {};

        setText(
            'forgery-stat',
            `${forg.forgery_score || 0}/100`
        );

        setWidth('forgerybar', forg.forgery_score);

        setText(
            'forgery-verdict-text',
            forg.verdict || 'No tampering detected'
        );

        const prov = data.provenance || {};

        setText(
            'prov-rating-stat',
            prov.provenance_rating || 'Neutral'
        );

        setWidth('realbar', prov.exif_found ? 85 : 20);

        setText('prov-note-text', prov.provenance_note || '');

        // 3. Tri-Perspective Visualizer
        const imageProperties = data.image_properties || {};

        const originalImg = document.getElementById('img-original');

        if (originalImg) {
            originalImg.src = data.image_url || '';
        }

        setText(
            'orig-dims',
            `${imageProperties.width ?? '—'} × ${imageProperties.height ?? '—'} px`
        );

        // ELA Heatmap
        const ela = forg.ela || {};
        const elaImg = document.getElementById('img-ela');

        if (elaImg) {
            if (ela.ela_heatmap) {
                elaImg.src = ela.ela_heatmap;
                elaImg.classList.remove('hidden');
            } else {
                elaImg.removeAttribute('src');
                elaImg.classList.add('hidden');
            }
        }

        setText(
            'ela-badge',
            (ela.ela_verdict || 'COMPRESSION MAP').toUpperCase()
        );

        setText(
            'ela-metrics-foot',
            `Mean Error: ${ela.mean_error ?? '—'} | Anomaly: ${ela.anomaly_ratio_pct ?? '—'}%`
        );

        setText(
            'ela-explain-body',
            ela.ela_explanation || 'No compression discrepancies observed.'
        );

        const elaStats = document.getElementById('ela-stats-row');

        if (elaStats) {
            elaStats.innerHTML = `
                <div class="stat-pill">Mean Error: <b>${esc(ela.mean_error ?? 0)}</b></div>
                <div class="stat-pill">Max Error: <b>${esc(ela.max_error ?? 0)}</b></div>
                <div class="stat-pill">Std Dev: <b>${esc(ela.std_error ?? 0)}</b></div>
                <div class="stat-pill">Anomaly Coverage: <b>${esc(ela.anomaly_ratio_pct ?? 0)}%</b></div>
            `;
        }

        // Noise Residual
        const noise = forg.noise || {};
        const noiseImg = document.getElementById('img-noise');

        if (noiseImg) {
            if (noise.noise_heatmap) {
                noiseImg.src = noise.noise_heatmap;
                noiseImg.classList.remove('hidden');
            } else {
                noiseImg.removeAttribute('src');
                noiseImg.classList.add('hidden');
            }
        }

        setText(
            'noise-badge',
            (noise.noise_verdict || 'SENSOR RESIDUAL').toUpperCase()
        );

        setText(
            'noise-metrics-foot',
            `Noise CV: ${noise.variance_dispersion_cv ?? '—'} | Outliers: ${noise.inconsistent_block_pct ?? '—'}%`
        );

        setText(
            'noise-explain-body',
            noise.noise_explanation || 'Uniform noise floor across spatial sectors.'
        );

        const noiseStats = document.getElementById('noise-stats-row');

        if (noiseStats) {
            noiseStats.innerHTML = `
                <div class="stat-pill">Mean Floor: <b>${esc(noise.mean_noise_variance ?? 0)}</b></div>
                <div class="stat-pill">Dispersion CV: <b>${esc(noise.variance_dispersion_cv ?? 0)}</b></div>
                <div class="stat-pill">Inconsistent Blocks: <b>${esc(noise.inconsistent_block_pct ?? 0)}%</b></div>
            `;
        }

        // Forgery Indicators
        const indList = forg.indicators || [];

        const safeSev = severity =>
            ['high', 'medium', 'low', 'info'].includes(severity)
                ? severity
                : 'info';

        const indEl = document.getElementById('forgery-ind-list');

        if (indEl) {
            indEl.innerHTML = indList.map(ind => `
                <div class="indicator sev-${safeSev(ind.severity)}">
                    <b>${esc(ind.module)}: ${esc(ind.title)}</b>
                    <p>${esc(ind.detail)}</p>
                </div>
            `).join('') ||
                '<p style="color:#71869d; font-size:11px;">No suspicious manipulation indicators triggered.</p>';
        }

        // 4. Digital Evidence and Hashes
        const dig = data.digital_evidence || {};
        const hashes = dig.hashes || {};

        setText(
            'integrity-badge',
            (hashes.integrity_status || 'VERIFIED CRYPTOGRAPHIC BASELINE').toUpperCase()
        );

        setText('hash-sha256', hashes.sha256 || '—');
        setText('hash-sha1', hashes.sha1 || '—');
        setText('hash-md5', hashes.md5 || '—');

        // Chain of Custody
        const coc = dig.chain_of_custody || {};
        const custodyEl = document.getElementById('custody-list');

        if (custodyEl) {
            custodyEl.innerHTML = `
                <p>Forensic Case ID <b>${esc(data.case_id)}</b></p>
                <p>Acquisition Status <b>${esc(coc.acquisition_status)}</b></p>
                <p>Acquisition Timestamp <b>${esc(data.analyzed_at)}</b></p>
                <p>Original Filename <b>${esc(data.filename)}</b></p>
                <p>Examiner Engine <b>${esc(coc.examiner_engine)}</b></p>
                <p>Cryptographic Baseline <b>${esc(hashes.integrity_status)}</b></p>
            `;
        }

        // Binary Container
        const cnt = dig.container || {};
        const containerEl = document.getElementById('container-list');

        if (containerEl) {
            containerEl.innerHTML = `
                <p>Detected Binary MIME <b>${esc(cnt.detected_mime)}</b></p>
                <p>Header Magic Bytes <code style="color:var(--cyan)">${esc(cnt.header_magic_bytes)}</code></p>
                <p>Extension Consistency <b>${cnt.extension_matches_header ? '✓ Valid Match' : '⚠ Mismatch'}</b></p>
                <p>File Size <b>${esc(cnt.file_size_kb)} KB (${esc(cnt.file_size_bytes)} bytes)</b></p>
                <p>Pixel Dimensions <b>${esc(cnt.width)} × ${esc(cnt.height)} px</b></p>
                <p>Total Resolution <b>${esc(cnt.megapixels)} Megapixels</b></p>
                <p>Color Space / Bit Depth <b>${esc(cnt.color_mode)} (${esc(cnt.bits_per_channel)}-bit)</b></p>
                <p>Aspect Ratio <b>${esc(cnt.aspect_ratio)}</b></p>
            `;
        }

        // Metadata Grid
        const metaEl = document.getElementById('meta-grid');

        if (metaEl) {
            metaEl.innerHTML = `
                <div class="meta-item"><div class="meta-label">Camera Make</div><div class="meta-val">${esc(prov.camera_make)}</div></div>
                <div class="meta-item"><div class="meta-label">Camera Model</div><div class="meta-val">${esc(prov.camera_model)}</div></div>
                <div class="meta-item"><div class="meta-label">Lens Model</div><div class="meta-val">${esc(prov.lens_model)}</div></div>
                <div class="meta-item"><div class="meta-label">ISO Sensitivity</div><div class="meta-val">${esc(prov.iso)}</div></div>
                <div class="meta-item"><div class="meta-label">Exposure Time</div><div class="meta-val">${esc(prov.exposure_time)}</div></div>
                <div class="meta-item"><div class="meta-label">F-Number (Aperture)</div><div class="meta-val">${esc(prov.f_number)}</div></div>
                <div class="meta-item"><div class="meta-label">Focal Length</div><div class="meta-val">${esc(prov.focal_length)}</div></div>
                <div class="meta-item"><div class="meta-label">Original Timestamp</div><div class="meta-val">${esc(prov.date_original)}</div></div>
                <div class="meta-item"><div class="meta-label">Software / Pipeline</div><div class="meta-val">${esc(prov.software)}</div></div>
                <div class="meta-item"><div class="meta-label">Artist / Creator</div><div class="meta-val">${esc(prov.artist_creator)}</div></div>
                <div class="meta-item"><div class="meta-label">EXIF Fields Count</div><div class="meta-val">${esc(prov.total_fields_extracted || 0)} fields</div></div>
                <div class="meta-item"><div class="meta-label">GPS Geolocation</div><div class="meta-val">${prov.has_gps ? 'Recorded' : 'Not recorded'}</div></div>
            `;
        }

        // Software Tamper Alert
        const tamperBox = document.getElementById('software-tamper-box');

        if (tamperBox) {
            if (
                prov.software_tampering_flags &&
                prov.software_tampering_flags.length > 0
            ) {
                tamperBox.classList.remove('hidden');

                tamperBox.innerHTML = `
                    <strong>⚠ SOFTWARE SIGNATURE DETECTED:</strong>
                    This file contains explicit metadata tags from known
                    digital editing / generation tools:
                    <b>${esc(prov.software_tampering_flags.join(', '))}</b>.
                `;
            } else {
                tamperBox.classList.add('hidden');
            }
        }

        // 5. AI Ensemble Predictions
        const predEl = document.getElementById('pred');

        if (predEl) {
            predEl.innerHTML = (ai.per_model_results || []).map(m => {
                if (m.error) {
                    return `
                        <div class="prediction-group">
                            <div class="prediction-model">
                                ${esc(m.model)}: Execution Error — ${esc(m.error)}
                            </div>
                        </div>
                    `;
                }

                const badges = (m.raw_predictions || []).map(p => `
                    <div class="prediction">
                        ${esc(p.label)} <b>${esc(p.score)}%</b>
                    </div>
                `).join('');

                return `
                    <div class="prediction-group">
                        <div class="prediction-model">
                            ${esc(m.model)} —
                            AI Likelihood:
                            <span style="color:var(--cyan)">
                                ${esc(m.ai_probability)}%
                            </span>
                            |
                            Real Likelihood:
                            <span style="color:var(--green)">
                                ${esc(m.real_probability)}%
                            </span>
                        </div>
                        <div class="prediction-badges">${badges}</div>
                    </div>
                `;
            }).join('');
        }

        // 6. Download Report and Disclaimer
        const reportEl = document.getElementById('report');

        if (reportEl) {
            reportEl.href = `/report/${encodeURIComponent(data.report_id)}`;
        }

        setText('disc', data.disclaimer || '');

        statusDiv.textContent =
            `Forensic analysis complete. Evidence report ${data.case_id} synthesized.`;

        resultsSec.scrollIntoView({ behavior: 'smooth' });

        console.log('DeepShield: Scan completed successfully.');

    } catch (err) {
        console.error('DeepShield scan error:', err);

        if (err.name === 'AbortError') {
            statusDiv.textContent =
                'Analysis timed out after 10 minutes. Check the Flask terminal for the processing step.';
        } else {
            statusDiv.textContent = `Error: ${err.message}`;
        }

    } finally {
        clearTimeout(timeoutId);
        go.disabled = !f.files.length;
        loadDiv.classList.add('hidden');
    }
};

// Reset Scan
const newBtn = document.getElementById('new');

if (newBtn) {
    newBtn.onclick = () => {
        f.value = '';
        nameDiv.textContent = '';
        statusDiv.textContent = '';
        go.disabled = true;

        document.getElementById('img-original')?.removeAttribute('src');
        document.getElementById('img-ela')?.removeAttribute('src');
        document.getElementById('img-noise')?.removeAttribute('src');

        resultsSec.classList.add('hidden');

        window.scrollTo({
            top: 0,
            behavior: 'smooth'
        });
    };
}

console.log('DeepShield AI: Forensic Interaction Engine loaded.');
