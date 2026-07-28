<?php

// Polyfill for WordPress escaping functions (standalone PHP — not a WP install).
if ( ! function_exists( 'esc_html' ) ) {
	function esc_html( $text ) {
		return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
	}
}

// Unified function to make curl requests
function pw_make_curl_request( $url, $method, $headers, $data = null ) {
	$ch = curl_init();
	curl_setopt( $ch, CURLOPT_URL, $url );
	curl_setopt( $ch, CURLOPT_CUSTOMREQUEST, $method );
	curl_setopt( $ch, CURLOPT_RETURNTRANSFER, true );
	curl_setopt( $ch, CURLOPT_HTTPHEADER, $headers );

	if ( $data ) {
		curl_setopt( $ch, CURLOPT_POSTFIELDS, json_encode( $data ) );
	}

	$response = curl_exec( $ch );
	if ( curl_errno( $ch ) ) {
		return 'Error:' . curl_error( $ch );
	}
	curl_close( $ch );
	return json_decode( $response, true );
}

// Get existing WAF rules for a zone
function pw_get_existing_waf_rules( $zone_id, $api_key, $api_email ) {
	$headers = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);

	// Get ruleset ID
	$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/rulesets";
	$response = pw_make_curl_request( $url, 'GET', $headers );

	if ( empty( $response['result'] ) ) {
		return array();
	}

	$ruleset_id = null;
	foreach ( $response['result'] as $ruleset ) {
		if ( 'zone' === $ruleset['kind'] && 'http_request_firewall_custom' === $ruleset['phase'] ) {
			$ruleset_id = $ruleset['id'];
			break;
		}
	}

	if ( ! $ruleset_id ) {
		return array(); // No custom WAF rules exist
	}

	// Get the rules from the ruleset
	$rules_url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/rulesets/{$ruleset_id}";
	$rules_response = pw_make_curl_request( $rules_url, 'GET', $headers );

	if ( isset( $rules_response['result']['rules'] ) ) {
		return $rules_response['result']['rules'];
	}

	return array();
}


// Get the list of all zones based on the account ID
function pw_get_cloudflare_zones( $account_ids, $api_key, $api_email ) {
	$all_zones = array(); // Array to hold all zones
	$per_page  = 50; // The maximum items per page you can request from the Cloudflare API for this endpoint

	foreach ( $account_ids as $account_id ) {
		$page = 1;
		do {
			$url      = "https://api.cloudflare.com/client/v4/zones?account.id=$account_id&page=$page&per_page=$per_page";
			$headers  = array(
				"X-Auth-Email: $api_email",
				"X-Auth-Key: $api_key",
				'Content-Type: application/json',
			);
			$response = pw_make_curl_request( $url, 'GET', $headers );

			if ( isset( $response['result'] ) ) {
				// Merge the retrieved zones into the allZones array
				$all_zones = array_merge( $all_zones, $response['result'] );
			}

			// Check if there are more pages to fetch
			$total_pages = isset( $response['result_info']['total_pages'] ) ? (int) $response['result_info']['total_pages'] : 1;
			$page++;

		} while ( $page <= $total_pages );
	}

	return $all_zones;
}

// Returns true if a rule description ends with [CUSTOM_FIRST], [CUSTOM_LAST], or legacy [CUSTOM].
function pw_is_custom_rule( $rule ) {
	$desc = isset( $rule['description'] ) ? trim( $rule['description'] ) : '';
	return (bool) preg_match( '/\[custom(?:_first|_last)?\]$/i', $desc );
}

// Returns 'first' or 'last' based on the [CUSTOM_FIRST]/[CUSTOM_LAST] tag in a rule's description.
// Legacy [CUSTOM] and [CUSTOM_FIRST] both return 'first'.
function pw_get_custom_rule_position( $rule ) {
	$desc = isset( $rule['description'] ) ? trim( $rule['description'] ) : '';
	return preg_match( '/\[custom_last\]$/i', $desc ) ? 'last' : 'first';
}

// Strips Cloudflare read-only fields from a rule so it can be re-submitted in a PUT payload.
function pw_strip_readonly_rule_fields( $rule ) {
	// 'notes' is a local-only field used by this tool; it is not a valid CF API field.
	$remove_fields = array( 'id', 'version', 'last_updated', 'ref', 'last_updated_index', 'notes' );
	foreach ( $remove_fields as $field ) {
		unset( $rule[ $field ] );
	}
	return $rule;
}

// Get the custom WAF ruleset ID for a zone, or null if none exists.
function pw_get_ruleset_id( $zone_id, $headers ) {
	$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/rulesets";
	$response = pw_make_curl_request( $url, 'GET', $headers );
	if ( ! empty( $response['result'] ) ) {
		foreach ( $response['result'] as $ruleset ) {
			if ( 'zone' === $ruleset['kind'] && 'http_request_firewall_custom' === $ruleset['phase'] ) {
				return $ruleset['id'];
			}
		}
	}
	return null;
}

// Create an empty custom WAF ruleset for a zone; returns the new ruleset ID or null.
function pw_create_zone_ruleset( $zone_id, $headers ) {
	$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/rulesets";
	$data     = array(
		'name'  => 'Custom ruleset for http_request_firewall_custom phase',
		'kind'  => 'zone',
		'phase' => 'http_request_firewall_custom',
	);
	$response = pw_make_curl_request( $url, 'POST', $headers, $data );
	return $response['result']['id'] ?? null;
}

// PUT a new set of rules into an existing ruleset; returns the API response.
function pw_replace_ruleset( $zone_id, $ruleset_id, $headers, $rules ) {
	$url  = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/rulesets/{$ruleset_id}";
	$data = array( 'rules' => $rules );
	return pw_make_curl_request( $url, 'PUT', $headers, $data );
}

// Apply a ruleset to a single zone. Returns ['success' => bool, 'message' => string].
// [CUSTOM_FIRST] rules are placed before managed rules; [CUSTOM_LAST] rules after. Legacy [CUSTOM] = first.
function pw_apply_ruleset_to_zone( $zone_id, $rules, $api_key, $email ) {
	$headers    = array(
		"X-Auth-Email: $email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$ruleset_id = pw_get_ruleset_id( $zone_id, $headers );
	if ( ! $ruleset_id ) {
		$ruleset_id = pw_create_zone_ruleset( $zone_id, $headers );
		if ( ! $ruleset_id ) {
			return array(
				'success' => false,
				'message' => 'Failed to create ruleset.',
			);
		}
	}
	$existing_rules = pw_get_existing_waf_rules( $zone_id, $api_key, $email );
	$first_rules    = array();
	$last_rules     = array();
	foreach ( $existing_rules as $rule ) {
		if ( pw_is_custom_rule( $rule ) ) {
			$clean = pw_strip_readonly_rule_fields( $rule );
			if ( 'last' === pw_get_custom_rule_position( $rule ) ) {
				$last_rules[] = $clean;
			} else {
				$first_rules[] = $clean;
			}
		}
	}
	// Strip local-only fields (e.g. 'notes') from new rules before sending to CF API.
	$clean_rules  = array_map( 'pw_strip_readonly_rule_fields', $rules );
	$merged_rules = array_values( array_merge( $first_rules, $clean_rules, $last_rules ) );
	$response     = pw_replace_ruleset( $zone_id, $ruleset_id, $headers, $merged_rules );
	if ( isset( $response['success'] ) && $response['success'] ) {
		return array(
			'success' => true,
			'message' => 'Updated successfully.',
		);
	}
	$err = isset( $response['errors'][0]['message'] ) ? $response['errors'][0]['message'] : 'Unknown error';
	return array(
		'success' => false,
		'message' => $err,
	);
}

function pw_cloudflare_ruleset_manager_process_zones( $rules = array() ) {
	$email       = CLOUDFLARE_EMAIL;
	$api_key     = CLOUDFLARE_API_KEY;
	$account_ids = CLOUDFLARE_ACCOUNT_IDS;
	$zone_ids    = isset( $_POST['pw_zone_ids'] ) ? $_POST['pw_zone_ids'] : array(); // phpcs:ignore WordPress.Security.NonceVerification

	if ( empty( $zone_ids ) ) {
		echo '<div class="notice notice-error"><p>Please enter all the required fields.</p></div>';
		return;
	}

	if ( empty( $rules ) ) {
		echo '<div class="notice notice-error"><p>Please make sure a valid rule set is selected.</p></div>';
		return;
	}

	$zones = pw_get_cloudflare_zones( $account_ids, $api_key, $email );

	foreach ( $zone_ids as $zone_id ) {
		$zone_name = '';
		foreach ( $zones as $zone ) {
			if ( $zone['id'] === $zone_id ) {
				$zone_name = htmlspecialchars( $zone['name'], ENT_QUOTES, 'UTF-8' );
				break;
			}
		}

		$result = pw_apply_ruleset_to_zone( $zone_id, $rules, $api_key, $email );
		if ( $result['success'] ) {
			echo '<div class="notice notice-success"><p>Successfully updated ruleset for domain: ' . $zone_name . '</p></div>';
		} else {
			$error_message = htmlspecialchars( $result['message'], ENT_QUOTES, 'UTF-8' );
			echo '<div class="notice notice-error"><p>Failed to update ruleset for domain: ' . $zone_name . '. Error: ' . $error_message . '</p></div>';
		}
	}
}

// ---- WAF expression diff helpers ----

// Split an expression string into clauses, using 'and'/'or' as line-break points.
function pw_split_expr_into_clauses( $text ) {
	$text        = preg_replace( '/\s+/', ' ', trim( $text ) );
	$parts       = preg_split( '/\s+(and|or)\s+/i', $text, -1, PREG_SPLIT_DELIM_CAPTURE );
	$clauses     = array();
	$parts_count = count( $parts );
	for ( $i = 0; $i < $parts_count; $i++ ) {
		if ( 0 === $i ) {
			$clauses[] = trim( $parts[ $i ] );
		} elseif ( 1 === $i % 2 ) {
			$connector = strtolower( trim( $parts[ $i ] ) );
			$clause    = isset( $parts[ $i + 1 ] ) ? trim( $parts[ $i + 1 ] ) : '';
			$clauses[] = $connector . ' ' . $clause;
			$i++;
		}
	}
	return array_values( array_filter( $clauses ) );
}

// LCS-based line diff: returns array of ['type' => same|removed|added, 'line' => string].
function pw_lcs_diff( $old_arr, $new_arr ) {
	$m  = count( $old_arr );
	$n  = count( $new_arr );
	$dp = array();
	for ( $i = 0; $i <= $m; $i++ ) {
		$dp[ $i ] = array_fill( 0, $n + 1, 0 );
	}
	for ( $i = 1; $i <= $m; $i++ ) {
		for ( $j = 1; $j <= $n; $j++ ) {
			if ( $old_arr[ $i - 1 ] === $new_arr[ $j - 1 ] ) {
				$dp[ $i ][ $j ] = $dp[ $i - 1 ][ $j - 1 ] + 1;
			} else {
				$dp[ $i ][ $j ] = max( $dp[ $i - 1 ][ $j ], $dp[ $i ][ $j - 1 ] );
			}
		}
	}
	$diff = array();
	$i    = $m;
	$j    = $n;
	while ( $i > 0 || $j > 0 ) {
		if ( $i > 0 && $j > 0 && $old_arr[ $i - 1 ] === $new_arr[ $j - 1 ] ) {
			array_unshift(
				$diff,
				array(
					'type' => 'same',
					'line' => $old_arr[ $i - 1 ],
				)
			);
			$i--;
			$j--;
		} elseif ( $j > 0 && ( 0 === $i || $dp[ $i ][ $j - 1 ] >= $dp[ $i - 1 ][ $j ] ) ) {
			array_unshift(
				$diff,
				array(
					'type' => 'added',
					'line' => $new_arr[ $j - 1 ],
				)
			);
			$j--;
		} else {
			array_unshift(
				$diff,
				array(
					'type' => 'removed',
					'line' => $old_arr[ $i - 1 ],
				)
			);
			$i--;
		}
	}
	return $diff;
}

// Convert a linear LCS diff into paired side-by-side rows.
function pw_diff_to_side_by_side( $diff_lines ) {
	$rows        = array();
	$removed_buf = array();
	$added_buf   = array();

	$flush = function () use ( &$rows, &$removed_buf, &$added_buf ) {
		$max = max( count( $removed_buf ), count( $added_buf ) );
		for ( $i = 0; $i < $max; $i++ ) {
			$rows[] = array(
				'left'       => isset( $removed_buf[ $i ] ) ? $removed_buf[ $i ] : '',
				'right'      => isset( $added_buf[ $i ] ) ? $added_buf[ $i ] : '',
				'left_type'  => isset( $removed_buf[ $i ] ) ? 'removed' : 'empty',
				'right_type' => isset( $added_buf[ $i ] ) ? 'added' : 'empty',
			);
		}
		$removed_buf = array();
		$added_buf   = array();
	};

	foreach ( $diff_lines as $entry ) {
		if ( 'same' === $entry['type'] ) {
			$flush();
			$rows[] = array(
				'left'       => $entry['line'],
				'right'      => $entry['line'],
				'left_type'  => 'same',
				'right_type' => 'same',
			);
		} elseif ( 'removed' === $entry['type'] ) {
			$removed_buf[] = $entry['line'];
		} elseif ( 'added' === $entry['type'] ) {
			$added_buf[] = $entry['line'];
		}
	}
	$flush();
	return $rows;
}

// Generate a clause-by-clause diff for a Cloudflare expression or short action string.
function pw_generate_char_diff( $old_text, $new_text ) {
	$old_clauses = pw_split_expr_into_clauses( $old_text );
	$new_clauses = pw_split_expr_into_clauses( $new_text );
	if ( empty( $old_clauses ) ) {
		$old_clauses = array( trim( $old_text ) );
	}
	if ( empty( $new_clauses ) ) {
		$new_clauses = array( trim( $new_text ) );
	}
	return array( 'diff_rows' => pw_diff_to_side_by_side( pw_lcs_diff( $old_clauses, $new_clauses ) ) );
}

// Build the HTML diff block for a single zone's rules comparison.
// Returns an HTML string ready to inject into .zone-diff-content.
function pw_build_zone_diff_html( $zone_name, $new_rules, $existing_rules ) {
	$custom_rules     = array_values( array_filter( $existing_rules, 'pw_is_custom_rule' ) );
	$managed_existing = array_values(
		array_filter(
			$existing_rules,
			function ( $r ) {
				return ! pw_is_custom_rule( $r );
			}
		)
	);

	$new_rules_map      = array();
	$existing_rules_map = array();
	foreach ( $new_rules as $r ) {
		$new_rules_map[ $r['description'] ?? '' ] = $r;
	}
	foreach ( $managed_existing as $r ) {
		$existing_rules_map[ $r['description'] ?? '' ] = $r;
	}

	$matching        = 0;
	$changing        = 0;
	$adding          = 0;
	$removing        = 0;
	$preserved_count = count( $custom_rules );
	foreach ( $managed_existing as $r ) {
		$desc = $r['description'] ?? '';
		if ( isset( $new_rules_map[ $desc ] ) ) {
			$is_same = ( ( $r['action'] ?? '' ) === ( $new_rules_map[ $desc ]['action'] ?? '' ) )
				&& ( ( $r['expression'] ?? '' ) === ( $new_rules_map[ $desc ]['expression'] ?? '' ) );
			$is_same ? $matching++ : $changing++;
		} else {
			$removing++;
		}
	}
	foreach ( $new_rules as $r ) {
		if ( ! isset( $existing_rules_map[ $r['description'] ?? '' ] ) ) {
			$adding++;
		}
	}

	$is_identical = ( 0 === $changing && 0 === $adding && 0 === $removing && count( $managed_existing ) > 0 );
	ob_start();
	?>
	<div class="zone-rules-comparison" data-zone-identical="<?php echo $is_identical ? 'true' : 'false'; ?>">
		<div class="rules-summary">
			<?php if ( 0 === count( $managed_existing ) ) : ?>
				<span class="rule-stat rule-stat-adding">+ New zone — all <?php echo count( $new_rules ); ?> rules will be added</span>
			<?php else : ?>
				<?php if ( $matching > 0 ) : ?>
					<span class="rule-stat rule-stat-matching">✓ <?php echo $matching; ?> matching</span>
				<?php endif; ?>
				<?php if ( $changing > 0 ) : ?>
					<span class="rule-stat rule-stat-changing">↻ <?php echo $changing; ?> changing</span>
				<?php endif; ?>
				<?php if ( $adding > 0 ) : ?>
					<span class="rule-stat rule-stat-adding">+ <?php echo $adding; ?> adding</span>
				<?php endif; ?>
				<?php if ( $removing > 0 ) : ?>
					<span class="rule-stat rule-stat-removing">− <?php echo $removing; ?> removing</span>
				<?php endif; ?>
				<?php if ( $preserved_count > 0 ) : ?>
					<span class="rule-stat rule-stat-preserved">⊙ <?php echo $preserved_count; ?> preserved</span>
				<?php endif; ?>
			<?php endif; ?>
		</div>
		<table class="rules-comparison-table">
			<thead>
				<tr><th>Status</th><th>Rule Description</th><th>Current Action</th><th>New Action</th></tr>
			</thead>
			<tbody>
				<?php foreach ( $managed_existing as $existing_rule ) : ?>
					<?php
					$desc            = $existing_rule['description'] ?? 'Unnamed Rule';
					$existing_action = $existing_rule['action'] ?? 'N/A';
					$existing_expr   = $existing_rule['expression'] ?? '';
					if ( isset( $new_rules_map[ $desc ] ) ) :
						$new_action   = $new_rules_map[ $desc ]['action'] ?? 'N/A';
						$new_expr     = $new_rules_map[ $desc ]['expression'] ?? '';
						$is_identical = ( $existing_action === $new_action && $existing_expr === $new_expr );
						$status_class = $is_identical ? 'matching' : 'changing';
						$rule_row_id  = 'diff-' . md5( $zone_name . '-' . $desc );
						?>
						<tr class="rule-<?php echo $status_class; ?>">
							<td class="rule-status">
								<span class="status-badge status-<?php echo $status_class; ?>">
									<?php echo $is_identical ? '✓ Match' : '↻ Change'; ?>
								</span>
							</td>
							<td class="rule-description">
								<strong><?php echo htmlspecialchars( $desc, ENT_QUOTES, 'UTF-8' ); ?></strong>
								<?php if ( ! $is_identical ) : ?>
									<button type="button" class="diff-toggle" onclick="toggleDiff(this,'<?php echo $rule_row_id; ?>')">
										<span class="toggle-icon">▶</span><span class="toggle-text"> Show Diff</span>
									</button>
								<?php endif; ?>
							</td>
							<td class="rule-action"><?php echo htmlspecialchars( $existing_action, ENT_QUOTES, 'UTF-8' ); ?></td>
							<td class="rule-action"><?php echo htmlspecialchars( $new_action, ENT_QUOTES, 'UTF-8' ); ?></td>
						</tr>
						<?php if ( ! $is_identical ) : ?>
							<tr id="<?php echo $rule_row_id; ?>" class="diff-row" style="display:none;">
								<td colspan="4">
									<div class="diff-container">
										<?php if ( $existing_expr !== $new_expr ) : ?>
											<?php $expr_diff = pw_generate_char_diff( $existing_expr, $new_expr ); ?>
											<div class="diff-section">
												<h5>Expression Changes:</h5>
												<table class="diff-side-by-side">
													<thead><tr><th>Before</th><th>After</th></tr></thead>
													<tbody>
													<?php foreach ( $expr_diff['diff_rows'] as $row ) : ?>
														<tr>
															<td class="diff-cell diff-cell-<?php echo $row['left_type']; ?>"><?php echo htmlspecialchars( $row['left'], ENT_QUOTES, 'UTF-8' ); ?></td>
															<td class="diff-cell diff-cell-<?php echo $row['right_type']; ?>"><?php echo htmlspecialchars( $row['right'], ENT_QUOTES, 'UTF-8' ); ?></td>
														</tr>
													<?php endforeach; ?>
													</tbody>
												</table>
											</div>
										<?php endif; ?>
										<?php if ( $existing_action !== $new_action ) : ?>
											<?php $action_diff = pw_generate_char_diff( $existing_action, $new_action ); ?>
											<div class="diff-section">
												<h5>Action Changes:</h5>
												<table class="diff-side-by-side">
													<thead><tr><th>Before</th><th>After</th></tr></thead>
													<tbody>
													<?php foreach ( $action_diff['diff_rows'] as $row ) : ?>
														<tr>
															<td class="diff-cell diff-cell-<?php echo $row['left_type']; ?>"><?php echo htmlspecialchars( $row['left'], ENT_QUOTES, 'UTF-8' ); ?></td>
															<td class="diff-cell diff-cell-<?php echo $row['right_type']; ?>"><?php echo htmlspecialchars( $row['right'], ENT_QUOTES, 'UTF-8' ); ?></td>
														</tr>
													<?php endforeach; ?>
													</tbody>
												</table>
											</div>
										<?php endif; ?>
									</div>
								</td>
							</tr>
						<?php endif; ?>
					<?php else : ?>
						<tr class="rule-removing">
							<td class="rule-status"><span class="status-badge status-removing">− Remove</span></td>
							<td class="rule-description"><strong><?php echo htmlspecialchars( $desc, ENT_QUOTES, 'UTF-8' ); ?></strong></td>
							<td class="rule-action"><?php echo htmlspecialchars( $existing_action, ENT_QUOTES, 'UTF-8' ); ?></td>
							<td class="rule-action"><em>—</em></td>
						</tr>
					<?php endif; ?>
				<?php endforeach; ?>
				<?php foreach ( $new_rules as $new_rule ) : ?>
					<?php
					$desc = $new_rule['description'] ?? 'Unnamed Rule';
					if ( ! isset( $existing_rules_map[ $desc ] ) ) :
						$new_action = $new_rule['action'] ?? 'N/A';
						?>
						<tr class="rule-adding">
							<td class="rule-status"><span class="status-badge status-adding">+ Add</span></td>
							<td class="rule-description"><strong><?php echo htmlspecialchars( $desc, ENT_QUOTES, 'UTF-8' ); ?></strong></td>
							<td class="rule-action"><em>—</em></td>
							<td class="rule-action"><?php echo htmlspecialchars( $new_action, ENT_QUOTES, 'UTF-8' ); ?></td>
						</tr>
					<?php endif; ?>
				<?php endforeach; ?>
				<?php foreach ( $custom_rules as $custom_rule ) : ?>
					<?php
					$desc          = $custom_rule['description'] ?? 'Unnamed Rule';
					$custom_action = $custom_rule['action'] ?? 'N/A';
					?>
					<tr class="rule-preserved">
						<td class="rule-status"><span class="status-badge status-preserved">⊙ Preserved</span></td>
						<td class="rule-description"><strong><?php echo htmlspecialchars( $desc, ENT_QUOTES, 'UTF-8' ); ?></strong></td>
						<td class="rule-action"><?php echo htmlspecialchars( $custom_action, ENT_QUOTES, 'UTF-8' ); ?></td>
						<td class="rule-action"><?php echo htmlspecialchars( $custom_action, ENT_QUOTES, 'UTF-8' ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
	</div>
	<?php
	return ob_get_clean();
}

// New function to get security feature status for a zone
function pw_get_zone_security_settings( $zone_id, $api_key, $api_email ) {
	$settings = array(
		'bot_fight_mode'       => 'Unknown',
		'block_ai_bots'        => 'Unknown',
		'ai_labyrinth'         => 'Unknown',
		'robots_management'    => 'Unknown',
		'javascript_detection' => 'Unknown',
	);

	$headers = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);

	// Bot Management API call
	$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/bot_management";
	$response = pw_make_curl_request( $url, 'GET', $headers );

	// Error checking
	if ( ! isset( $response['success'] ) || true !== $response['success'] ) {
		return $settings;
	}

	if ( isset( $response['result'] ) ) {
		$result = $response['result'];

		// Bot Fight Mode
		$settings['bot_fight_mode'] = isset( $result['fight_mode'] ) && ! empty( $result['fight_mode'] )
			? 'On' : 'Off';

		// AI Bots Protection
		if ( isset( $result['ai_bots_protection'] ) ) {
			if ( 'block' === $result['ai_bots_protection'] ) {
				$settings['block_ai_bots'] = 'On';
			} elseif ( 'log' === $result['ai_bots_protection'] ) {
				$settings['block_ai_bots'] = 'Log Only';
			} else {
				$settings['block_ai_bots'] = 'Off';
			}
		}

		// AI Labyrinth (Crawler Protection)
		if ( isset( $result['crawler_protection'] ) ) {
			if ( 'enabled' === $result['crawler_protection'] ) {
				$settings['ai_labyrinth'] = 'On';
			} else {
				$settings['ai_labyrinth'] = 'Off';
			}
		}

		// Robots.txt Management
		$settings['robots_management'] = isset( $result['is_robots_txt_managed'] ) && $result['is_robots_txt_managed']
			? 'On' : 'Off';

		// JavaScript Detection
		if ( isset( $result['enable_js'] ) ) {
			$settings['javascript_detection'] = ! empty( $result['enable_js'] ) ? 'On' : 'Off';
		}
	}

	return $settings;
}

// Get DNS proxy status for a zone (checks if any DNS records have proxy enabled)
function pw_get_zone_proxy_status( $zone_id, $api_key, $api_email ) {
	$headers = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);

	$per_page      = 100;
	$page          = 1;
	$proxied_count = 0;
	$total_count   = 0;

	do {
		$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records?per_page={$per_page}&page={$page}";
		$response = pw_make_curl_request( $url, 'GET', $headers );

		if ( ! isset( $response['success'] ) || true !== $response['success'] ) {
			return 'Unknown';
		}

		if ( isset( $response['result'] ) && is_array( $response['result'] ) ) {
			foreach ( $response['result'] as $record ) {
				// Only count proxiable record types
				if ( in_array( $record['type'], array( 'A', 'AAAA', 'CNAME' ), true ) ) {
					$total_count++;
					if ( isset( $record['proxied'] ) && $record['proxied'] ) {
						$proxied_count++;
					}
				}
			}
		}

		$total_pages = isset( $response['result_info']['total_pages'] ) ? (int) $response['result_info']['total_pages'] : 1;
		$page++;

	} while ( $page <= $total_pages );

	if ( 0 === $total_count ) {
		return 'No Records';
	}

	if ( $proxied_count === $total_count ) {
		return 'All On';
	} elseif ( $proxied_count > 0 ) {
		return "Mixed ({$proxied_count}/{$total_count})";
	} else {
		return 'All Off';
	}
}

// Get all proxiable DNS records (A, AAAA, CNAME) for a zone
function pw_get_zone_dns_records( $zone_id, $api_key, $api_email ) {
	$headers = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);

	$per_page    = 100;
	$page        = 1;
	$all_records = array();

	do {
		$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records?per_page={$per_page}&page={$page}";
		$response = pw_make_curl_request( $url, 'GET', $headers );

		if ( ! isset( $response['success'] ) || true !== $response['success'] ) {
			return array();
		}

		if ( isset( $response['result'] ) && is_array( $response['result'] ) ) {
			foreach ( $response['result'] as $record ) {
				// Only include proxiable record types
				if ( in_array( $record['type'], array( 'A', 'AAAA', 'CNAME' ), true ) ) {
					$all_records[] = array(
						'id'      => $record['id'],
						'type'    => $record['type'],
						'name'    => $record['name'],
						'content' => $record['content'],
						'proxied' => isset( $record['proxied'] ) ? $record['proxied'] : false,
						'ttl'     => isset( $record['ttl'] ) ? $record['ttl'] : 1,
					);
				}
			}
		}

		$total_pages = isset( $response['result_info']['total_pages'] ) ? (int) $response['result_info']['total_pages'] : 1;
		$page++;

	} while ( $page <= $total_pages );

	return $all_records;
}

// Toggle proxy status for all DNS records in a zone
function pw_toggle_zone_proxy_status( $zone_id, $api_key, $api_email, $enable_proxy ) {
	$headers = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);

	$per_page      = 100;
	$page          = 1;
	$updated_count = 0;
	$error_count   = 0;

	do {
		$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records?per_page={$per_page}&page={$page}";
		$response = pw_make_curl_request( $url, 'GET', $headers );

		if ( ! isset( $response['success'] ) || true !== $response['success'] ) {
			return array(
				'success' => false,
				'message' => 'Failed to fetch DNS records',
			);
		}

		if ( isset( $response['result'] ) && is_array( $response['result'] ) ) {
			foreach ( $response['result'] as $record ) {
				// Only update proxiable record types
				if ( in_array( $record['type'], array( 'A', 'AAAA', 'CNAME' ), true ) ) {
					// Only update if the current state is different
					if ( $record['proxied'] !== $enable_proxy ) {
						$update_url  = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records/{$record['id']}";
						$update_data = array(
							'type'    => $record['type'],
							'name'    => $record['name'],
							'content' => $record['content'],
							'proxied' => $enable_proxy,
						);

						// Add TTL if not proxied
						if ( ! $enable_proxy && isset( $record['ttl'] ) ) {
							$update_data['ttl'] = $record['ttl'];
						}

						$update_response = pw_make_curl_request( $update_url, 'PATCH', $headers, $update_data );

						if ( isset( $update_response['success'] ) && $update_response['success'] ) {
							$updated_count++;
						} else {
							$error_count++;
						}
					}
				}
			}
		}

		$total_pages = isset( $response['result_info']['total_pages'] ) ? (int) $response['result_info']['total_pages'] : 1;
		$page++;

	} while ( $page <= $total_pages );

	return array(
		'success' => true,
		'updated' => $updated_count,
		'errors'  => $error_count,
	);
}

// Create a backup of all DNS proxy statuses
function pw_create_proxy_backup( $account_ids, $api_key, $api_email ) {
	$backup_data = array(
		'timestamp' => time(),
		'date'      => gmdate( 'Y-m-d H:i:s' ),
		'zones'     => array(),
	);

	// Get all zones
	$zones = pw_get_cloudflare_zones( $account_ids, $api_key, $api_email );

	foreach ( $zones as $zone ) {
		$zone_id     = $zone['id'];
		$zone_name   = $zone['name'];
		$dns_records = pw_get_zone_dns_records( $zone_id, $api_key, $api_email );

		$zone_backup = array(
			'zone_id'   => $zone_id,
			'zone_name' => $zone_name,
			'records'   => array(),
		);

		foreach ( $dns_records as $record ) {
			$zone_backup['records'][] = array(
				'id'      => $record['id'],
				'type'    => $record['type'],
				'name'    => $record['name'],
				'content' => $record['content'],
				'proxied' => $record['proxied'],
			);
		}

		$backup_data['zones'][] = $zone_backup;
	}

	// Create backups directory if it doesn't exist
	$backup_dir = __DIR__ . '/backups';
	if ( ! is_dir( $backup_dir ) ) {
		mkdir( $backup_dir, 0755, true );
	}

	// Create filename with timestamp
	$filename = 'proxy_backup_' . gmdate( 'Y-m-d_H-i-s' ) . '.json';
	$filepath = $backup_dir . '/' . $filename;

	// Save backup
	$json_data = json_encode( $backup_data, JSON_PRETTY_PRINT );
	file_put_contents( $filepath, $json_data );

	return array(
		'success'  => true,
		'filename' => $filename,
		'filepath' => $filepath,
		'count'    => count( $backup_data['zones'] ),
	);
}

// Get list of available backups
function pw_get_proxy_backups() {
	$backup_dir = __DIR__ . '/backups';
	$backups    = array();

	if ( ! is_dir( $backup_dir ) ) {
		return $backups;
	}

	$files = glob( $backup_dir . '/proxy_backup_*.json' );

	foreach ( $files as $file ) {
		$filename = basename( $file );
		$data     = json_decode( file_get_contents( $file ), true );

		if ( $data && isset( $data['timestamp'] ) ) {
			$backups[] = array(
				'filename'  => $filename,
				'filepath'  => $file,
				'timestamp' => $data['timestamp'],
				'date'      => $data['date'],
				'zones'     => isset( $data['zones'] ) ? count( $data['zones'] ) : 0,
			);
		}
	}

	// Sort by timestamp, newest first
	usort(
		$backups,
		function ( $a, $b ) {
			return $b['timestamp'] - $a['timestamp'];
		}
	);

	return $backups;
}

// Get the most recent backup timestamp
function pw_get_latest_backup_time() {
	$backups = pw_get_proxy_backups();
	if ( empty( $backups ) ) {
		return 0;
	}
	return $backups[0]['timestamp'];
}

// Check if we can disable all (within 1 hour of last backup)
function pw_can_disable_all() {
	$latest_backup = pw_get_latest_backup_time();
	if ( $latest_backup === 0 ) {
		return false;
	}

	$one_hour_ago = time() - 3600;
	return $latest_backup >= $one_hour_ago;
}

// Restore from a backup file
function pw_restore_proxy_backup( $filename, $api_key, $api_email ) {
	$backup_dir = __DIR__ . '/backups';
	$filepath   = $backup_dir . '/' . basename( $filename );

	if ( ! file_exists( $filepath ) ) {
		return array(
			'success' => false,
			'message' => 'Backup file not found',
		);
	}

	$backup_data = json_decode( file_get_contents( $filepath ), true );

	if ( ! $backup_data || ! isset( $backup_data['zones'] ) ) {
		return array(
			'success' => false,
			'message' => 'Invalid backup file',
		);
	}

	$headers       = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$updated_count = 0;
	$error_count   = 0;
	$skipped_count = 0;

	foreach ( $backup_data['zones'] as $zone_backup ) {
		$zone_id = $zone_backup['zone_id'];

		foreach ( $zone_backup['records'] as $record_backup ) {
			$record_id      = $record_backup['id'];
			$desired_status = $record_backup['proxied'];

			// Get current status
			$get_url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records/{$record_id}";
			$get_response = pw_make_curl_request( $get_url, 'GET', $headers );

			if ( ! isset( $get_response['success'] ) || ! $get_response['success'] ) {
				$error_count++;
				continue;
			}

			$current_record = $get_response['result'];

			// Skip if already in desired state
			if ( $current_record['proxied'] === $desired_status ) {
				$skipped_count++;
				continue;
			}

			// Update the record
			$update_url  = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records/{$record_id}";
			$update_data = array(
				'type'    => $record_backup['type'],
				'name'    => $record_backup['name'],
				'content' => $record_backup['content'],
				'proxied' => $desired_status,
			);

			if ( ! $desired_status ) {
				$update_data['ttl'] = 1;
			}

			$update_response = pw_make_curl_request( $update_url, 'PATCH', $headers, $update_data );

			if ( isset( $update_response['success'] ) && $update_response['success'] ) {
				$updated_count++;
			} else {
				$error_count++;
			}
		}
	}

	return array(
		'success' => true,
		'updated' => $updated_count,
		'skipped' => $skipped_count,
		'errors'  => $error_count,
	);
}

// Disable all proxy for all zones
function pw_disable_all_proxy( $account_ids, $api_key, $api_email ) {
	$zones = pw_get_cloudflare_zones( $account_ids, $api_key, $api_email );

	$headers       = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$updated_count = 0;
	$error_count   = 0;

	foreach ( $zones as $zone ) {
		$zone_id     = $zone['id'];
		$dns_records = pw_get_zone_dns_records( $zone_id, $api_key, $api_email );

		foreach ( $dns_records as $record ) {
			// Only update if currently proxied
			if ( $record['proxied'] ) {
				$update_url  = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records/{$record['id']}";
				$update_data = array(
					'type'    => $record['type'],
					'name'    => $record['name'],
					'content' => $record['content'],
					'proxied' => false,
					'ttl'     => 1,
				);

				$update_response = pw_make_curl_request( $update_url, 'PATCH', $headers, $update_data );

				if ( isset( $update_response['success'] ) && $update_response['success'] ) {
					$updated_count++;
				} else {
					$error_count++;
				}
			}
		}
	}

	return array(
		'success' => true,
		'updated' => $updated_count,
		'errors'  => $error_count,
	);
}

// Disable all proxy for a specific zone
function pw_disable_zone_proxy( $zone_id, $api_key, $api_email ) {
	$dns_records = pw_get_zone_dns_records( $zone_id, $api_key, $api_email );

	$headers       = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$updated_count = 0;
	$error_count   = 0;

	foreach ( $dns_records as $record ) {
		// Only update if currently proxied
		if ( $record['proxied'] ) {
			$update_url  = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records/{$record['id']}";
			$update_data = array(
				'type'    => $record['type'],
				'name'    => $record['name'],
				'content' => $record['content'],
				'proxied' => false,
				'ttl'     => 1,
			);

			$update_response = pw_make_curl_request( $update_url, 'PATCH', $headers, $update_data );

			if ( isset( $update_response['success'] ) && $update_response['success'] ) {
				$updated_count++;
			} else {
				$error_count++;
			}
		}
	}

	return array(
		'success' => true,
		'updated' => $updated_count,
		'errors'  => $error_count,
	);
}

// =============================================================================
// Fail2ban Integration Functions
// =============================================================================

// Get the account name for a Cloudflare account ID.
// Return a URL-safe slug for a Cloudflare account based on its nickname in CLOUDFLARE_ACCOUNT_NAMES.
// Falls back to "account{N}" if no name is configured.
function pw_get_account_slug( $account_idx ) {
	$names = defined( 'CLOUDFLARE_ACCOUNT_NAMES' ) ? CLOUDFLARE_ACCOUNT_NAMES : array();
	$name  = isset( $names[ $account_idx ] ) ? $names[ $account_idx ] : '';
	if ( '' === $name ) {
		return 'account' . ( (int) $account_idx + 1 );
	}
	$slug = strtolower( $name );
	$slug = preg_replace( '/[^a-z0-9]+/', '-', $slug );
	$slug = trim( $slug, '-' );
	return $slug;
}

// Get all IP Lists for a Cloudflare account.
function pw_get_account_lists( $account_id, $api_key, $api_email ) {
	$headers  = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$url      = "https://api.cloudflare.com/client/v4/accounts/{$account_id}/rules/lists";
	$response = pw_make_curl_request( $url, 'GET', $headers );

	if ( isset( $response['success'] ) && $response['success'] && isset( $response['result'] ) ) {
		return $response['result'];
	}
	return array();
}

// Check whether the fail2ban IP list exists in a Cloudflare account.
function pw_fail2ban_list_exists( $account_id, $api_key, $api_email ) {
	$list_id = defined( 'FAIL2BAN_LIST_ID' ) ? FAIL2BAN_LIST_ID : 'cf_fail2ban_blocked';
	$lists   = pw_get_account_lists( $account_id, $api_key, $api_email );
	foreach ( $lists as $list ) {
		if ( isset( $list['name'] ) && $list['name'] === $list_id ) {
			return true;
		}
	}
	return false;
}

// Return the 32-char hex UUID of the fail2ban IP list for a given account, or empty string if not found.
function pw_get_fail2ban_list_uuid( $account_id, $api_key, $api_email ) {
	$list_id = defined( 'FAIL2BAN_LIST_ID' ) ? FAIL2BAN_LIST_ID : 'cf_fail2ban_blocked';
	$lists   = pw_get_account_lists( $account_id, $api_key, $api_email );
	foreach ( $lists as $list ) {
		if ( isset( $list['name'], $list['id'] ) && $list['name'] === $list_id ) {
			return $list['id'];
		}
	}
	return '';
}

// Create the fail2ban IP list in a Cloudflare account.
function pw_create_account_list( $account_id, $api_key, $api_email ) {
	$list_id = defined( 'FAIL2BAN_LIST_ID' ) ? FAIL2BAN_LIST_ID : 'cf_fail2ban_blocked';
	$headers = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$url     = "https://api.cloudflare.com/client/v4/accounts/{$account_id}/rules/lists";
	$data    = array(
		'name'        => $list_id,
		'description' => 'IPs banned by fail2ban, managed automatically by cloudflare-fail2ban',
		'kind'        => 'ip',
	);

	$response = pw_make_curl_request( $url, 'POST', $headers, $data );

	if ( isset( $response['success'] ) && $response['success'] ) {
		return array( 'success' => true );
	}
	$error = isset( $response['errors'][0]['message'] ) ? $response['errors'][0]['message'] : 'Unknown error';
	return array(
		'success' => false,
		'message' => $error,
	);
}

// Discover the Cloudflare permission group ID for "Account Filter Lists Write".
// This avoids hardcoding a UUID that could change across API versions.
function pw_get_fail2ban_permission_group_id( $api_key, $api_email ) {
	$headers  = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$url      = 'https://api.cloudflare.com/client/v4/user/tokens/permission_groups';
	$response = pw_make_curl_request( $url, 'GET', $headers );

	if ( empty( $response['result'] ) ) {
		return null;
	}

	foreach ( $response['result'] as $group ) {
		$name   = strtolower( $group['name'] ?? '' );
		$scopes = $group['scopes'] ?? array();

		$is_account_scoped = in_array( 'com.cloudflare.api.account', $scopes, true );
		$is_filter_lists   = strpos( $name, 'filter' ) !== false || strpos( $name, 'lists' ) !== false;
		$is_write          = strpos( $name, 'write' ) !== false || strpos( $name, 'edit' ) !== false;

		if ( $is_account_scoped && $is_filter_lists && $is_write ) {
			return $group['id'];
		}
	}
	return null;
}

/**
 * Create a limited-scope Cloudflare API token for fail2ban (Account Filter Lists: Edit only).
 *
 * SECURITY: The token value is NEVER returned to the caller. It is written directly
 * to disk (chmod 600) and the in-memory variable is immediately unset.
 * Response contains only a boolean success and the file path — never the token value.
 *
 * @param string $account_id  Cloudflare account ID to scope the token to.
 * @param int    $account_idx Zero-based index in CLOUDFLARE_ACCOUNT_IDS (determines filename).
 * @param string $api_key     Global Cloudflare API key.
 * @param string $api_email   Cloudflare account email.
 * @return array{success: bool, message?: string, filepath?: string}
 */
function pw_create_fail2ban_token( $account_id, $account_idx, $api_key, $api_email ) {
	$token_path = defined( 'FAIL2BAN_TOKEN_PATH' ) ? FAIL2BAN_TOKEN_PATH : '';
	if ( empty( $token_path ) ) {
		return array(
			'success' => false,
			'message' => 'FAIL2BAN_TOKEN_PATH is not configured',
		);
	}

	$num        = (int) $account_idx + 1;
	$slug       = pw_get_account_slug( $account_idx );
	$token_file = rtrim( $token_path, '/' ) . '/cloudflare-api-key-' . $slug;

	$perm_group_id = pw_get_fail2ban_permission_group_id( $api_key, $api_email );
	if ( ! $perm_group_id ) {
		return array(
			'success' => false,
			'message' => 'Could not find Account Filter Lists Write permission group via API',
		);
	}

	$headers = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$data    = array(
		'name'     => 'fail2ban-' . $slug,
		'policies' => array(
			array(
				'effect'            => 'allow',
				'resources'         => array(
					"com.cloudflare.api.account.{$account_id}" => '*',
				),
				'permission_groups' => array(
					array( 'id' => $perm_group_id ),
				),
			),
		),
	);

	$url      = 'https://api.cloudflare.com/client/v4/user/tokens';
	$response = pw_make_curl_request( $url, 'POST', $headers, $data );

	if ( ! isset( $response['success'] ) || ! $response['success'] ) {
		$error = isset( $response['errors'][0]['message'] ) ? $response['errors'][0]['message'] : 'Token creation failed';
		return array(
			'success' => false,
			'message' => $error,
		);
	}

	$token_value = $response['result']['value'] ?? null;
	if ( empty( $token_value ) ) {
		return array(
			'success' => false,
			'message' => 'Token created but value was not returned by API',
		);
	}

	// Ensure the directory exists with tight permissions before writing.
	$dir = dirname( $token_file );
	if ( ! is_dir( $dir ) ) {
		mkdir( $dir, 0700, true );
	}

	// Write token to disk, then immediately discard the value from memory.
	$bytes_written = file_put_contents( $token_file, $token_value );
	unset( $token_value ); // SECURITY: value must not linger in memory.

	if ( false === $bytes_written ) {
		return array(
			'success' => false,
			'message' => 'Token created in Cloudflare but could not write to ' . $token_file . '. Check directory permissions.',
		);
	}

	chmod( $token_file, 0600 );
	return array(
		'success'  => true,
		'filepath' => $token_file,
	);
}

/**
 * Generate the cloudflare-fail2ban-config shell file content for a given server.
 *
 * SECURITY: This output contains account IDs, server-side file paths, and list UUIDs ONLY.
 * No token values are included — they reside in separate local files.
 *
 * @param string $server_slug FAIL2BAN_SERVERS key for the target server.
 * @param string $server_name Human-readable server name for the config file header.
 * @param array  $list_uuids  Map of account_id => list UUID (32-char hex), pre-fetched by caller.
 * @return string Shell configuration file content.
 */
function pw_generate_fail2ban_config( $server_slug, $server_name, $list_uuids = array() ) {
	$all_accounts = defined( 'CLOUDFLARE_ACCOUNTS' ) ? CLOUDFLARE_ACCOUNTS : array();
	$list_id      = defined( 'FAIL2BAN_LIST_ID' ) ? FAIL2BAN_LIST_ID : 'cf_fail2ban_blocked';

	$ids_block   = '';
	$files_block = '';
	$uuids_block = '';
	$names_block = '';
	foreach ( $all_accounts as $idx => $account ) {
		// Skip accounts that list servers explicitly but don't include this one.
		if ( isset( $account['servers'] ) && ! in_array( $server_slug, $account['servers'], true ) ) {
			continue;
		}
		$slug         = pw_get_account_slug( $idx );
		$uuid         = isset( $list_uuids[ $account['id'] ] ) ? $list_uuids[ $account['id'] ] : '';
		$name         = isset( $account['name'] ) ? str_replace( array( '"', '\\', '$', '`' ), '', $account['name'] ) : $slug;
		$ids_block   .= "    \"{$account['id']}\"\n";
		$files_block .= "    \"/root/.cloudflare/cloudflare-api-key-{$slug}\"\n";
		$uuids_block .= "    \"{$uuid}\"\n";
		$names_block .= "    \"{$name}\"\n";
	}

	$safe_name = str_replace( array( '"', '\\', '$', '`' ), '', $server_name );

	$config  = "# Cloudflare Fail2ban Configuration\n";
	$config .= '# Generated by cloudflare.localhost on ' . gmdate( 'Y-m-d H:i:s' ) . " UTC\n";
	$config .= "# Server: {$safe_name}\n";
	$config .= "# Deploy to: /usr/local/bin/cloudflare-fail2ban/cloudflare-fail2ban-config\n\n";
	$config .= "CLOUDFLARE_LIST_ID=\"{$list_id}\"\n\n";
	$config .= "CLOUDFLARE_ACCOUNT_IDS=(\n{$ids_block})\n\n";
	$config .= "CLOUDFLARE_API_KEY_FILES=(\n{$files_block})\n\n";
	$config .= "# Pre-resolved list UUIDs — Cloudflare API URLs require the hex UUID, not the name.\n";
	$config .= "# Regenerate this config if you recreate a list (UUID changes).\n";
	$config .= "CLOUDFLARE_LIST_UUIDS=(\n{$uuids_block})\n\n";
	$config .= "# Human-readable account nicknames for log output (must match order of CLOUDFLARE_ACCOUNT_IDS).\n";
	$config .= "CLOUDFLARE_ACCOUNT_NICKNAMES=(\n{$names_block})\n\n";
	$config .= "SERVER_NAME=\"{$safe_name}\"\n";

	return $config;
}

// =============================================================================

// Restore proxy settings for a specific zone from backup
function pw_restore_zone_from_backup( $zone_id, $filename, $api_key, $api_email ) {
	$backup_dir = __DIR__ . '/backups';
	$filepath   = $backup_dir . '/' . basename( $filename );

	if ( ! file_exists( $filepath ) ) {
		return array(
			'success' => false,
			'message' => 'Backup file not found',
		);
	}

	$backup_data = json_decode( file_get_contents( $filepath ), true );

	if ( ! $backup_data || ! isset( $backup_data['zones'] ) ) {
		return array(
			'success' => false,
			'message' => 'Invalid backup file',
		);
	}

	// Find the zone in the backup
	$zone_backup = null;
	foreach ( $backup_data['zones'] as $zone ) {
		if ( $zone['zone_id'] === $zone_id ) {
			$zone_backup = $zone;
			break;
		}
	}

	if ( ! $zone_backup ) {
		return array(
			'success' => false,
			'message' => 'Zone not found in backup',
		);
	}

	$headers       = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$updated_count = 0;
	$error_count   = 0;
	$skipped_count = 0;
	$records_state = array(); // Track final state of all records

	foreach ( $zone_backup['records'] as $record_backup ) {
		$record_id      = $record_backup['id'];
		$desired_status = $record_backup['proxied'];

		// Get current status
		$get_url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records/{$record_id}";
		$get_response = pw_make_curl_request( $get_url, 'GET', $headers );

		if ( ! isset( $get_response['success'] ) || ! $get_response['success'] ) {
			$error_count++;
			continue;
		}

		$current_record = $get_response['result'];

		// Skip if already in desired state
		if ( $current_record['proxied'] === $desired_status ) {
			$skipped_count++;
			// Still add to records_state for UI update
			$records_state[] = array(
				'id'      => $record_id,
				'proxied' => $desired_status,
			);
			continue;
		}

		// Update the record
		$update_url  = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records/{$record_id}";
		$update_data = array(
			'type'    => $record_backup['type'],
			'name'    => $record_backup['name'],
			'content' => $record_backup['content'],
			'proxied' => $desired_status,
		);

		if ( ! $desired_status ) {
			$update_data['ttl'] = 1;
		}

		$update_response = pw_make_curl_request( $update_url, 'PATCH', $headers, $update_data );

		if ( isset( $update_response['success'] ) && $update_response['success'] ) {
			$updated_count++;
			$records_state[] = array(
				'id'      => $record_id,
				'proxied' => $desired_status,
			);
		} else {
			$error_count++;
		}
	}

	return array(
		'success' => true,
		'updated' => $updated_count,
		'skipped' => $skipped_count,
		'errors'  => $error_count,
		'records' => $records_state,
	);
}

if ( ! function_exists( 'pre_r' ) ) :
	function pre_r( $data ) {
		print '<pre class="squarecandy-pre-r">';
		print_r( $data ); // phpcs:ignore
		print '</pre>';
	}
endif;

// =============================================================================
// Parked Domain Helpers
// =============================================================================

// Get ALL DNS records for a zone (any record type) — used to detect existing records
// before applying the parked-domain template.
// Build the list of DNS records that pw_park_apply will create, in normalized
// form (lowercase names, TXT content without outer quotes) for comparison.
function pw_park_build_expected_records( $domain, $primary_domain ) {
	return array(
		array(
			'type'    => 'CNAME',
			'name'    => strtolower( $domain ),
			'content' => strtolower( $primary_domain ),
		),
		array(
			'type'    => 'CNAME',
			'name'    => strtolower( 'www.' . $domain ),
			'content' => strtolower( $primary_domain ),
		),
		array(
			'type'    => 'TXT',
			'name'    => strtolower( $domain ),
			'content' => 'v=spf1 -all',
		),
		array(
			'type'    => 'TXT',
			'name'    => strtolower( '*.' . $domain ),
			'content' => 'v=spf1 -all',
		),
		array(
			'type'    => 'TXT',
			'name'    => strtolower( '_dmarc.' . $domain ),
			'content' => 'v=dmarc1; p=reject; sp=reject; adkim=s; aspf=s',
		),
		array(
			'type'    => 'MX',
			'name'    => strtolower( $domain ),
			'content' => '.',
		),
		array(
			'type'    => 'MX',
			'name'    => strtolower( '*.' . $domain ),
			'content' => '.',
		),
	);
}

// Smart DNS check: separates existing records into 'matching' (already correct)
// and 'foreign' (unexpected — must be cleared). Returns has_blockers=true only
// when foreign records exist.
function pw_park_check_dns_smart( $zone_id, $domain, $primary_domain, $api_key, $api_email ) {
	$existing = pw_park_get_all_dns_records( $zone_id, $api_key, $api_email );
	$expected = pw_park_build_expected_records( $domain, $primary_domain );

	$foreign  = array();
	$matching = array();

	foreach ( $existing as $rec ) {
		$type    = strtoupper( isset( $rec['type'] ) ? $rec['type'] : '' );
		$name    = strtolower( trim( isset( $rec['name'] ) ? $rec['name'] : '', '.' ) );
		$content = trim( isset( $rec['content'] ) ? $rec['content'] : '' );

		// Strip surrounding double-quotes from TXT content for comparison.
		if ( 'TXT' === $type && strlen( $content ) >= 2
			&& '"' === $content[0] && '"' === substr( $content, -1 ) ) {
			$content = substr( $content, 1, -1 );
		}
		$content_norm = strtolower( $content );

		$is_match = false;
		foreach ( $expected as $exp ) {
			if ( $exp['type'] === $type && $exp['name'] === $name && $exp['content'] === $content_norm ) {
				$is_match = true;
				break;
			}
		}

		$row = array(
			'type'    => $type,
			'name'    => $name,
			'content' => $content,
		);
		if ( $is_match ) {
			$matching[] = $row;
		} else {
			$foreign[] = $row;
		}
	}

	return array(
		'foreign'      => $foreign,
		'matching'     => $matching,
		'has_blockers' => ! empty( $foreign ),
	);
}

function pw_park_get_all_dns_records( $zone_id, $api_key, $api_email ) {
	$headers     = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$per_page    = 100;
	$page        = 1;
	$all_records = array();

	do {
		$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records?per_page={$per_page}&page={$page}";
		$response = pw_make_curl_request( $url, 'GET', $headers );

		if ( ! isset( $response['success'] ) || true !== $response['success'] ) {
			return array();
		}

		if ( isset( $response['result'] ) && is_array( $response['result'] ) ) {
			foreach ( $response['result'] as $record ) {
				$all_records[] = array(
					'id'      => isset( $record['id'] ) ? $record['id'] : '',
					'type'    => isset( $record['type'] ) ? $record['type'] : '',
					'name'    => isset( $record['name'] ) ? $record['name'] : '',
					'content' => isset( $record['content'] ) ? $record['content'] : '',
				);
			}
		}

		$total_pages = isset( $response['result_info']['total_pages'] ) ? (int) $response['result_info']['total_pages'] : 1;
		$page++;

	} while ( $page <= $total_pages );

	return $all_records;
}

// Create a single DNS record for a zone.
// Returns ['success' => bool, 'message' => string].
function pw_park_create_dns_record( $zone_id, $api_key, $api_email, $record_data ) {
	$headers  = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);
	$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/dns_records";
	$response = pw_make_curl_request( $url, 'POST', $headers, $record_data );

	if ( isset( $response['success'] ) && true === $response['success'] ) {
		return array(
			'success' => true,
			'message' => 'Created.',
		);
	}
	// Error code 81057 = "An identical record already exists."
	// Error code 81053 = "An A, AAAA, or CNAME record with that host already exists."
	// Both mean the record is already in place — treat as skipped, not a failure.
	$err_code = isset( $response['errors'][0]['code'] ) ? (int) $response['errors'][0]['code'] : 0;
	$err      = isset( $response['errors'][0]['message'] ) ? $response['errors'][0]['message'] : 'Unknown error';
	if (
		81057 === $err_code ||
		81053 === $err_code ||
		false !== stripos( $err, 'identical record already exists' ) ||
		false !== stripos( $err, 'A, AAAA, or CNAME record with that host already exists' )
	) {
		return array(
			'success' => true,
			'skipped' => true,
			'message' => 'Already exists — skipped.',
		);
	}
	return array(
		'success' => false,
		'message' => $err,
	);
}

// Create or replace the redirect ruleset for a parked zone.
// Adds a single 301 redirect rule sending all traffic to $primary_domain.
// Returns ['success' => bool, 'message' => string].
function pw_park_set_redirect_rule( $zone_id, $primary_domain, $api_key, $api_email ) {
	$headers = array(
		"X-Auth-Email: $api_email",
		"X-Auth-Key: $api_key",
		'Content-Type: application/json',
	);

	$rule = array(
		'expression'        => 'true',
		'action'            => 'redirect',
		'action_parameters' => array(
			'from_value' => array(
				'target_url'            => array(
					'value' => 'https://' . $primary_domain,
				),
				'status_code'           => 301,
				'preserve_query_string' => false,
			),
		),
		'description'       => 'Redirect all traffic to primary domain [PARKED]',
		'enabled'           => true,
	);

	// Use the phase entrypoint — PUT creates or replaces the redirect ruleset.
	$url      = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/rulesets/phases/http_request_redirect/entrypoint";
	$data     = array( 'rules' => array( $rule ) );
	$response = pw_make_curl_request( $url, 'PUT', $headers, $data );

	if ( isset( $response['success'] ) && true === $response['success'] ) {
		return array(
			'success' => true,
			'message' => 'Redirect rule set.',
		);
	}
	$err = isset( $response['errors'][0]['message'] ) ? $response['errors'][0]['message'] : 'Unknown error';
	return array(
		'success' => false,
		'message' => $err,
	);
}

// Apply all parked-domain DNS records to a zone plus a 301 redirect rule.
// Returns ['success' => bool, 'dns' => [...per-record results], 'redirect' => [...]].
function pw_park_apply( $zone_id, $domain, $primary_domain, $api_key, $api_email ) {
	$records = array(
		array(
			'type'    => 'CNAME',
			'name'    => $domain,
			'content' => $primary_domain,
			'proxied' => true,
			'ttl'     => 1,
		),
		array(
			'type'    => 'CNAME',
			'name'    => 'www.' . $domain,
			'content' => $primary_domain,
			'proxied' => true,
			'ttl'     => 1,
		),
		array(
			'type'    => 'TXT',
			'name'    => $domain,
			'content' => '"v=spf1 -all"',
			'ttl'     => 1,
		),
		array(
			'type'    => 'TXT',
			'name'    => '*.' . $domain,
			'content' => '"v=spf1 -all"',
			'ttl'     => 1,
		),
		array(
			'type'    => 'TXT',
			'name'    => '_dmarc.' . $domain,
			'content' => '"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"',
			'ttl'     => 1,
		),
		array(
			'type'     => 'MX',
			'name'     => $domain,
			'content'  => '.',
			'priority' => 0,
			'ttl'      => 1,
		),
		array(
			'type'     => 'MX',
			'name'     => '*.' . $domain,
			'content'  => '.',
			'priority' => 0,
			'ttl'      => 1,
		),
	);

	$dns_results = array();
	$all_dns_ok  = true;
	foreach ( $records as $record ) {
		$label  = $record['type'] . ' ' . $record['name'];
		$result = pw_park_create_dns_record( $zone_id, $api_key, $api_email, $record );
		if ( ! $result['success'] ) {
			$all_dns_ok = false;
		}
		$dns_results[] = array(
			'label'   => $label,
			'success' => $result['success'],
			'skipped' => ! empty( $result['skipped'] ),
			'message' => $result['message'],
		);
	}

	// The redirect rule phase is not available via the API for standard zones.
	// Always return manual=true so the UI can prompt the user to add it via the dashboard.
	$redirect_result = array(
		'success' => false,
		'manual'  => true,
		'message' => 'Must be added manually via Cloudflare Dashboard.',
	);

	return array(
		'success'  => $all_dns_ok,
		'dns'      => $dns_results,
		'redirect' => $redirect_result,
	);
}
