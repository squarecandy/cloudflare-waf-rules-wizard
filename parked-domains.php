<?php
/**
 * Parked Domain Setup page
 *
 * Wizard that sets up DNS records and a 301 redirect rule for one or more
 * parked/secondary domains pointing to a primary domain.
 *
 * Steps:
 *   1. Choose account
 *   2. Choose primary domain (single select from account zones)
 *   3. Choose parked domains (multi-select from remaining zones)
 *   4. Check existing DNS — must be cleared before applying
 *   5. Apply: CNAME, SPF, DMARC, null-MX records + 301 redirect rule
 */

// Direct access protection
defined( 'CLOUDFLARE_API_KEY' ) || exit( 'No direct script access allowed' );

$park_accounts = defined( 'CLOUDFLARE_ACCOUNTS' ) ? CLOUDFLARE_ACCOUNTS : array();
?>
<style>
.park-wizard h3 { margin-top: 2em; padding-bottom: 0.4em; border-bottom: 2px solid #e2e6ea; }
.park-step { margin: 1.5em 0; padding: 1.2em 1.4em; border: 1px solid #dee2e6; border-radius: 5px; background: #fff; }
.park-step.disabled { opacity: 0.45; pointer-events: none; }
.park-step-num { display: inline-block; width: 1.8em; height: 1.8em; line-height: 1.8em; text-align: center; border-radius: 50%; background: #007bff; color: #fff; font-weight: 700; font-size: 0.95em; margin-right: 0.5em; vertical-align: middle; }
.park-step.disabled .park-step-num { background: #adb5bd; }
.park-step h4 { display: inline; font-size: 1em; vertical-align: middle; }
.park-step-body { margin-top: 1em; }
.park-select-wide { min-width: 320px; max-width: 100%; padding: 0.45em 0.6em; font-size: 1em; border: 1px solid #adb5bd; border-radius: 4px; }
.park-checkbox-list { margin: 0.5em 0; }
.park-checkbox-list label { display: flex; align-items: center; gap: 0.5em; padding: 0.35em 0; cursor: pointer; font-family: monospace; font-size: 0.95em; }
.park-checkbox-list label:hover { color: #0056b3; }
.park-checkbox-list input[type="checkbox"] { width: 1.1em; height: 1.1em; flex-shrink: 0; cursor: pointer; }
.park-btn { padding: 6px 16px; cursor: pointer; border-radius: 4px; font-size: 0.9em; border: 1px solid #0056b3; background: #007bff; color: #fff; margin-top: 0.6em; }
.park-btn:hover:not(:disabled) { background: #0056b3; }
.park-btn.outline { background: #fff; color: #007bff; border-color: #007bff; }
.park-btn.outline:hover:not(:disabled) { background: #e8f0fe; }
.park-btn:disabled { opacity: 0.5; cursor: not-allowed; }
.park-btn-danger { background: #dc3545; border-color: #b02a37; }
.park-btn-danger:hover:not(:disabled) { background: #b02a37; }
.park-check-row { display: flex; align-items: flex-start; gap: 0.8em; padding: 0.5em 0; border-bottom: 1px solid #f0f0f0; flex-wrap: wrap; }
.park-check-row:last-child { border-bottom: none; }
.park-check-domain { font-family: monospace; font-size: 0.9em; min-width: 200px; }
.park-badge { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 0.8em; font-weight: 600; white-space: nowrap; }
.park-badge.ok      { background: #d4edda; color: #155724; }
.park-badge.warn    { background: #fff3cd; color: #856404; }
.park-badge.err     { background: #f8d7da; color: #721c24; }
.park-badge.loading { background: #e2e3e5; color: #383d41; }
.park-badge.info    { background: #cce5ff; color: #004085; }
.park-record-list { font-size: 0.8em; color: #555; margin-top: 0.3em; font-family: monospace; }
.park-results-zone { border: 1px solid #dee2e6; border-radius: 4px; padding: 0.8em 1em; margin: 0.6em 0; }
.park-results-zone h5 { margin: 0 0 0.5em; font-size: 0.95em; }
.park-result-row { display: flex; align-items: center; gap: 0.5em; padding: 2px 0; font-size: 0.85em; }
.park-result-label { font-family: monospace; }
.park-confirm-box { background: #fff3cd; border: 1px solid #ffc107; border-radius: 4px; padding: 1em 1.2em; margin: 0.8em 0; }
.park-confirm-box p { margin: 0 0 0.6em; }
.park-confirm-box label { cursor: pointer; font-weight: 600; }
#park-dns-check-results { margin-top: 0.8em; }
#park-apply-results { margin-top: 0.8em; }
.park-msg { font-size: 0.85em; margin-left: 6px; }
.park-msg.ok  { color: #155724; }
.park-msg.err { color: #721c24; }
</style>

<div class="park-wizard">

<h2>Parked Domain Setup</h2>
<p>Applies standard parked-domain DNS records (CNAME, SPF, DMARC, null-MX) and a 301 redirect rule to one or more secondary domains, pointing all traffic to a single primary domain.</p>

<!-- ── Step 1: Account ─────────────────────────────────────────────────────── -->
<div class="park-step" id="park-step-1">
	<span class="park-step-num">1</span><h4>Choose Account</h4>
	<div class="park-step-body">
		<label for="park-account-select">Cloudflare Account:</label><br>
		<select id="park-account-select" class="park-select-wide">
			<option value="">— select account —</option>
			<?php foreach ( $park_accounts as $park_acct ) : ?>
				<option value="<?php echo htmlspecialchars( $park_acct['id'], ENT_QUOTES, 'UTF-8' ); ?>">
					<?php echo htmlspecialchars( $park_acct['name'], ENT_QUOTES, 'UTF-8' ); ?>
				</option>
			<?php endforeach; ?>
		</select>
		<span id="park-zones-loading" class="park-msg" style="display:none">Loading zones&hellip;</span>
	</div>
</div>

<!-- ── Step 2: Primary Domain ─────────────────────────────────────────────── -->
<div class="park-step disabled" id="park-step-2">
	<span class="park-step-num">2</span><h4>Choose Primary Domain</h4>
	<div class="park-step-body">
		<label for="park-primary-select">All traffic from parked domains will redirect to this domain:</label><br>
		<select id="park-primary-select" class="park-select-wide">
			<option value="">— choose account first —</option>
		</select>
	</div>
</div>

<!-- ── Step 3: Parked Domains ─────────────────────────────────────────────── -->
<div class="park-step disabled" id="park-step-3">
	<span class="park-step-num">3</span><h4>Choose Parked Domains</h4>
	<div class="park-step-body">
		<p>Select one or more domains to park:</p>
		<div id="park-parked-list" class="park-checkbox-list">
			<em style="color:#888">— choose primary domain first —</em>
		</div>
		<button id="park-check-btn" class="park-btn" style="margin-top:0.8em" disabled>Check DNS Records</button>
	</div>
</div>

<!-- ── Step 4: DNS Check Results ──────────────────────────────────────────── -->
<div class="park-step disabled" id="park-step-4">
	<span class="park-step-num">4</span><h4>DNS Check</h4>
	<div class="park-step-body">
		<div id="park-dns-check-results"></div>
		<div id="park-confirm-section" style="display:none">
			<div class="park-confirm-box">
				<p><strong>Action required before continuing:</strong> One or more parked domains already have DNS records. You must manually delete all existing DNS records for those domains in the Cloudflare Dashboard before applying the parked-domain template.</p>
				<p>For each flagged domain, go to: <strong>Cloudflare Dashboard → [domain] → DNS → Records</strong> and delete all records.</p>
				<label>
					<input type="checkbox" id="park-confirm-cleared"> I have deleted all existing DNS records for all flagged domains.
				</label>
			</div>
		</div>
		<div id="park-apply-section" style="display:none; margin-top: 0.8em;">
			<button id="park-apply-btn" class="park-btn" disabled>Apply Parked Domain Settings</button>
			<span id="park-apply-status" class="park-msg" style="display:none"></span>
		</div>
	</div>
</div>

<!-- ── Step 5: Apply Results ──────────────────────────────────────────────── -->
<div class="park-step disabled" id="park-step-5">
	<span class="park-step-num">5</span><h4>Results</h4>
	<div class="park-step-body">
		<div id="park-apply-results"></div>
		<p id="park-manual-note" style="display:none"><strong>DNS records applied.</strong> Remember to add the 301 redirect rule manually using the link above.</p>
	</div>
</div>

</div><!-- .park-wizard -->

<script>
(function () {
	'use strict';

	var accountSelect  = document.getElementById('park-account-select');
	var primarySelect  = document.getElementById('park-primary-select');
	var parkedList     = document.getElementById('park-parked-list');
	var checkBtn       = document.getElementById('park-check-btn');
	var applyBtn       = document.getElementById('park-apply-btn');
	var confirmCheck   = document.getElementById('park-confirm-cleared');
	var zonesLoading   = document.getElementById('park-zones-loading');
	var checkResults   = document.getElementById('park-dns-check-results');
	var confirmSection = document.getElementById('park-confirm-section');
	var applySection   = document.getElementById('park-apply-section');
	var applyStatus    = document.getElementById('park-apply-status');
	var applyResults   = document.getElementById('park-apply-results');
	var manualNote     = document.getElementById('park-manual-note');
	var step2          = document.getElementById('park-step-2');
	var step3          = document.getElementById('park-step-3');
	var step4          = document.getElementById('park-step-4');
	var step5          = document.getElementById('park-step-5');

	// ── Utility ────────────────────────────────────────────────────────────
	function enableStep(el) { el.classList.remove('disabled'); }
	function disableStep(el) { el.classList.add('disabled'); }

	function badge(type, text) {
		return '<span class="park-badge ' + type + '">' + text + '</span>';
	}

	function ajaxPost(data, callback) {
		var xhr = new XMLHttpRequest();
		xhr.open('POST', 'ajax-handler.php', true);
		xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
		xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest');
		xhr.onload = function () {
			if (200 === xhr.status) {
				try {
					callback(null, JSON.parse(xhr.responseText));
				} catch (e) {
					callback('JSON parse error: ' + xhr.responseText, null);
				}
			} else {
				callback('HTTP ' + xhr.status, null);
			}
		};
		xhr.onerror = function () { callback('Network error', null); };
		var pairs = [];
		for (var key in data) {
			if (Object.prototype.hasOwnProperty.call(data, key)) {
				pairs.push(encodeURIComponent(key) + '=' + encodeURIComponent(data[key]));
			}
		}
		xhr.send(pairs.join('&'));
	}

	function resetFrom(step) {
		if (step <= 2) {
			primarySelect.innerHTML = '<option value="">— loading —</option>';
			parkedList.innerHTML    = '<em style="color:#888">— choose primary first —</em>';
			checkBtn.disabled       = true;
			disableStep(step2);
		}
		if (step <= 3) {
			disableStep(step3);
			checkBtn.disabled = true;
		}
		if (step <= 4) {
			checkResults.innerHTML  = '';
			confirmSection.style.display = 'none';
			applySection.style.display   = 'none';
			if (confirmCheck) { confirmCheck.checked = false; }
			applyBtn.disabled = true;
			disableStep(step4);
		}
		if (step <= 5) {
			applyResults.innerHTML = '';
			manualNote.style.display = 'none';
			disableStep(step5);
		}
	}

	// ── Step 1 → Load zones for account ────────────────────────────────────
	accountSelect.addEventListener('change', function () {
		var accountId = this.value;
		resetFrom(2);
		if (!accountId) { return; }

		zonesLoading.style.display = 'inline';
		ajaxPost({ setting: 'park_get_account_zones', account_id: accountId }, function (err, data) {
			zonesLoading.style.display = 'none';
			if (err || !data || !data.success) {
				primarySelect.innerHTML = '<option value="">Error loading zones</option>';
				return;
			}
			var zones = data.zones || [];
			var html = '<option value="">— select primary domain —</option>';
			zones.forEach(function (z) { html += '<option value="' + esc(z.id) + '" data-name="' + esc(z.name) + '">' + esc(z.name) + '</option>'; });
			primarySelect.innerHTML = html;
			enableStep(step2);
			enableStep(step3);
		});
	});

	// ── Step 2 → Populate parked checkbox list ─────────────────────────────
	primarySelect.addEventListener('change', function () {
		resetFrom(3);
		var primaryId = this.value;
		var accountId = accountSelect.value;
		if (!accountId || !primaryId) { return; }

		var html = '';
		var primaryOpts = primarySelect.options;
		for (var i = 0; i < primaryOpts.length; i++) {
			var opt = primaryOpts[i];
			if (!opt.value || opt.value === primaryId) { continue; }
			var zid  = esc(opt.value);
			var zname = esc(opt.getAttribute('data-name') || opt.text.trim());
			html += '<label>'
				+ '<input type="checkbox" class="park-parked-cb" value="' + zid + '" data-name="' + zname + '">'
				+ zname
				+ '</label>';
		}
		if (!html) { html = '<em style="color:#888">No other zones in this account</em>'; }
		parkedList.innerHTML = html;
		enableStep(step3);

		// Wire change events on new checkboxes.
		var cbs = parkedList.querySelectorAll('.park-parked-cb');
		for (var ci = 0; ci < cbs.length; ci++) {
			cbs[ci].addEventListener('change', function () { resetFrom(4); updateCheckBtn(); });
		}
		updateCheckBtn();
	});

	function updateCheckBtn() {
		var cbs = parkedList.querySelectorAll('.park-parked-cb:checked');
		checkBtn.disabled = !cbs.length || !primarySelect.value;
	}

	// ── Step 4 → DNS check ─────────────────────────────────────────────────
	checkBtn.addEventListener('click', function () {
		checkBtn.disabled = true;
		checkResults.innerHTML = '';
		confirmSection.style.display = 'none';
		applySection.style.display   = 'none';
		applyBtn.disabled            = true;
		if (confirmCheck) { confirmCheck.checked = false; }

		var selected    = getSelectedParked();
		var primaryName = getPrimaryName();
		if (!selected.length) { checkBtn.disabled = false; return; }

		enableStep(step4);
		runDnsChecks(selected, primaryName, function (anyBlockers) {
			if (anyBlockers) {
				confirmSection.style.display = 'block';
			} else {
				applySection.style.display = 'block';
				applyBtn.disabled = false;
			}
			checkBtn.disabled = false;
		});
	});

	// ── Step 4 → Confirm checkbox: re-check DNS before enabling apply ──────
	if (confirmCheck) {
		confirmCheck.addEventListener('change', function () {
			if (!this.checked) {
				applySection.style.display = 'none';
				applyBtn.disabled = true;
				return;
			}
			// Re-verify that foreign records are actually gone.
			confirmCheck.disabled = true;
			var selected    = getSelectedParked();
			var primaryName = getPrimaryName();
			runDnsChecks(selected, primaryName, function (anyBlockers) {
				confirmCheck.disabled = false;
				if (anyBlockers) {
					// Still dirty — uncheck and keep warning visible.
					confirmCheck.checked = false;
					confirmSection.style.display = 'block';
				} else {
					confirmSection.style.display = 'none';
					applySection.style.display = 'block';
					applyBtn.disabled = false;
				}
			});
		});
	}

	// ── Helper: run DNS check for an array of zones ────────────────────────
	function runDnsChecks(selected, primaryName, onComplete) {
		var html = '<div>';
		selected.forEach(function (zone) {
			html += '<div class="park-check-row" id="park-check-' + zone.id + '">'
				+ '<span class="park-check-domain">' + esc(zone.name) + '</span>'
				+ badge('loading', 'Checking\u2026')
				+ '</div>';
		});
		html += '</div>';
		checkResults.innerHTML = html;

		var pending    = selected.length;
		var anyBlockers = false;

		selected.forEach(function (zone) {
			ajaxPost(
				{ setting: 'park_check_dns', zone_id: zone.id, domain: zone.name, primary_domain: primaryName },
				function (err, data) {
					var rowEl  = document.getElementById('park-check-' + zone.id);
					if (!rowEl) { return; }
					var badgeEl = rowEl.querySelector('.park-badge');

					if (err || !data || !data.success) {
						anyBlockers = true;
						if (badgeEl) { badgeEl.className = 'park-badge err'; badgeEl.textContent = 'Error'; }
					} else if (data.has_blockers) {
						anyBlockers = true;
						var n = data.foreign ? data.foreign.length : 0;
						if (badgeEl) {
							badgeEl.className   = 'park-badge warn';
							badgeEl.textContent = n + ' foreign record' + (n !== 1 ? 's' : '') + ' \u2014 must clear';
						}
						var extra = '<div class="park-record-list">';
						(data.foreign || []).forEach(function (r) { extra += '\u26a0 ' + r.type + ' ' + r.name + '<br>'; });
						extra += '</div>';
						if (data.matching && data.matching.length) {
							extra += '<div class="park-record-list" style="color:#155724">';
							data.matching.forEach(function (r) { extra += '\u2713 ' + r.type + ' ' + r.name + ' (already correct)<br>'; });
							extra += '</div>';
						}
						rowEl.insertAdjacentHTML('beforeend', extra);
					} else {
						if (badgeEl) {
							badgeEl.className   = 'park-badge ok';
							badgeEl.textContent = (data.matching && data.matching.length) ? 'Already configured' : 'Clear \u2014 no records';
						}
						if (data.matching && data.matching.length) {
							var m = '<div class="park-record-list" style="color:#155724">';
							data.matching.forEach(function (r) { m += '\u2713 ' + r.type + ' ' + r.name + '<br>'; });
							m += '</div>';
							rowEl.insertAdjacentHTML('beforeend', m);
						}
					}

					pending--;
					if (0 === pending) { onComplete(anyBlockers); }
				}
			);
		});
	}

	// ── Helper: get the selected primary domain name ────────────────────────
	function getPrimaryName() {
		var opt = primarySelect.options[primarySelect.selectedIndex];
		return opt ? (opt.getAttribute('data-name') || '') : '';
	}

	// ── Helper: collect checked parked zones ───────────────────────────────
	function getSelectedParked() {
		var result = [];
		var cbs = parkedList.querySelectorAll('.park-parked-cb:checked');
		for (var i = 0; i < cbs.length; i++) {
			result.push({ id: cbs[i].value, name: cbs[i].getAttribute('data-name') || cbs[i].value });
		}
		return result;
	}

	// ── Step 5 → Apply ─────────────────────────────────────────────────────
	applyBtn.addEventListener('click', function () {
		applyBtn.disabled = true;
		applyStatus.style.display = 'inline';
		applyStatus.className     = 'park-msg';
		applyStatus.textContent   = 'Applying\u2026';
		applyResults.innerHTML    = '';

		var primaryName = getPrimaryName();

		var selected = getSelectedParked();

		if (!selected.length || !primaryName) {
			applyStatus.textContent = 'Nothing to apply.';
			applyBtn.disabled = false;
			return;
		}

		enableStep(step5);

		var pending  = selected.length;
		var allOk    = true;

		selected.forEach(function (zone) {
			ajaxPost(
				{
					setting:        'park_apply',
					zone_id:        zone.id,
					domain:         zone.name,
					primary_domain: primaryName,
				},
				function (err, data) {
					var html = '<div class="park-results-zone"><h5>' + esc(zone.name) + '</h5>';

					if (err || !data) {
						allOk = false;
						html += '<p class="park-msg err">Request failed: ' + esc(err || 'Unknown error') + '</p>';
					} else {
						// DNS results.
						(data.dns || []).forEach(function (r) {
							var cls, icon;
							if (r.skipped) {
								cls  = 'warn';
								icon = '&#8211;'; // en-dash = skipped
							} else if (r.success) {
								cls  = 'ok';
								icon = '&#10003;';
							} else {
								cls  = 'err';
								icon = '&#10007;';
							}
							html += '<div class="park-result-row">'
								+ badge(cls, icon)
								+ '<span class="park-result-label">' + esc(r.label) + '</span>';
							if (!r.success) { html += '<span class="park-msg err">' + esc(r.message) + '</span>'; allOk = false; }
							else if (r.skipped) { html += '<span class="park-msg">' + esc(r.message) + '</span>'; }
							html += '</div>';
						});
						// Redirect rule — always a manual step (API phase not available for standard zones).
						html += '<div class="park-result-row">'
							+ badge('info', '&#8594;')
							+ '<span class="park-result-label">301 Redirect Rule &rarr; https://' + esc(primaryName) + '</span>'
							+ '<span class="park-msg">Add manually in the Cloudflare Dashboard';
						if (data.redirect_dashboard_url) {
							html += ' &mdash; <a href="' + esc(data.redirect_dashboard_url) + '" target="_blank" rel="noopener">Open Redirect Rules &nearr;</a>';
						}
						html += '</span></div>';
					}

					html += '</div>';
					applyResults.insertAdjacentHTML('beforeend', html);

					pending--;
					if (0 === pending) {
						applyStatus.style.display = 'none';
						if (allOk) {
							manualNote.style.display = 'block';
						}
					}
				}
			);
		});
	});

	// ── HTML escape helper ──────────────────────────────────────────────────
	function esc(str) {
		return String(str)
			.replace(/&/g, '&amp;')
			.replace(/</g, '&lt;')
			.replace(/>/g, '&gt;')
			.replace(/"/g, '&quot;');
	}
}());
</script>
