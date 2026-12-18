package com.yueguard.android.engine

import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.PolicyRule
import com.yueguard.android.net.TemporaryGrant
import com.yueguard.android.net.formatInstantUtc
import java.time.Instant
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class PolicyEvaluatorTest {

    private fun rule(
        id: String,
        type: String,
        payload: JsonObject,
        priority: Int = 100,
        enabled: Boolean = true,
        moduleId: String = MODULE_ID_APP_USAGE,
    ) = PolicyRule(
        id = id,
        ruleId = id,
        moduleId = moduleId,
        ruleType = type,
        schemaVersion = 1,
        enabled = enabled,
        priority = priority,
        payload = payload,
    )

    private fun pkgTarget(pkg: String) = buildJsonObject {
        put("type", "package")
        put("value", pkg)
    }

    private fun catTarget(cat: String) = buildJsonObject {
        put("type", "category")
        put("value", cat)
    }

    private fun groupTarget(gid: String, inlinePkgs: List<String> = emptyList()) = buildJsonObject {
        put("type", "app_group")
        put("value", gid)
        if (inlinePkgs.isNotEmpty()) {
            put("packages", JsonArray(inlinePkgs.map { JsonPrimitive(it) }))
        }
    }

    // --- 1. Rule Target & 5 Rule Schema Validation Tests ---

    @Test
    fun parseRuleTargetSupportsCanonicalFlatShorthandAndRejectsConflicts() {
        val t1 = PolicyEvaluator.parseRuleTarget(buildJsonObject { put("target", "*") })
        assertEquals(TargetType.GLOBAL, t1.type)
        assertEquals("*", t1.value)

        val t2 = PolicyEvaluator.parseRuleTarget(buildJsonObject {
            put("target_type", "package")
            put("target_value", "com.game.a")
        })
        assertEquals(TargetType.PACKAGE, t2.type)
        assertEquals("com.game.a", t2.value)

        val t3 = PolicyEvaluator.parseRuleTarget(buildJsonObject {
            put("category", "Games")
        })
        assertEquals(TargetType.CATEGORY, t3.type)
        assertEquals("games", t3.value)

        // Conflicting shorthands rejected
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseRuleTarget(buildJsonObject {
                put("package_id", "com.game.a")
                put("category", "games")
            })
        }

        // Conflicting canonical vs flat rejected
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseRuleTarget(buildJsonObject {
                put("target", pkgTarget("com.game.a"))
                put("target_type", "package")
                put("target_value", "com.game.b")
            })
        }
    }

    @Test
    fun validatesAllFiveRuleSchemasAndRejectsInvalidPayloads() {
        // daily_quota valid (single-side 0 allowed, fallback positive daily_limit_sec allowed)
        val dq = PolicyEvaluator.parseDailyQuota(buildJsonObject {
            put("package_id", "com.game.a")
            put("weekday_limit_sec", 0)
            put("weekend_limit_sec", 3600)
            put("action", "warn")
        })
        assertEquals(0L, dq.weekdayLimitSec)
        assertEquals(3600L, dq.weekendLimitSec)
        assertEquals(RuleAction.WARN, dq.action)

        val dqFallback = PolicyEvaluator.parseDailyQuota(buildJsonObject {
            put("package_id", "com.game.a")
            put("daily_limit_sec", 1800)
        })
        assertEquals(1800L, dqFallback.weekdayLimitSec)
        assertEquals(1800L, dqFallback.weekendLimitSec)

        // daily_quota invalid: degenerate all-zero (both weekday & weekend == 0), negative, & >86400
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseDailyQuota(buildJsonObject {
                put("package_id", "com.game.a")
                put("daily_limit_sec", 0)
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseDailyQuota(buildJsonObject {
                put("package_id", "com.game.a")
                put("weekday_limit_sec", 0)
                put("weekend_limit_sec", 0)
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseDailyQuota(buildJsonObject {
                put("package_id", "com.game.a")
                put("weekday_limit_sec", 0)
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseDailyQuota(buildJsonObject {
                put("package_id", "com.game.a")
                put("weekday_limit_sec", -1)
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseDailyQuota(buildJsonObject {
                put("package_id", "com.game.a")
                put("weekday_limit_sec", 86401)
            })
        }

        // session_limit rejects max_continuous_sec == 0
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseSessionLimit(buildJsonObject {
                put("package_id", "com.game.a")
                put("max_continuous_sec", 0)
            })
        }

        // schedule_block strict HH:MM validation (rejects +1:00, -1:00, 01:+5, equal start/end, warn action, empty days, day 0)
        listOf("+1:00", "-1:00", "01:+5", "24:00", "9:00").forEach { badStart ->
            assertThrows(RuleValidationException::class.java) {
                PolicyEvaluator.parseHHMM(badStart, allow24 = false)
            }
        }
        assertEquals(1440, PolicyEvaluator.parseHHMM("24:00", allow24 = true))

        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseScheduleBlock(buildJsonObject {
                put("target", "*")
                put("days_of_week", JsonArray(emptyList()))
                put("start_local_time", "22:00")
                put("end_local_time", "07:00")
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseScheduleBlock(buildJsonObject {
                put("target", "*")
                put("days_of_week", JsonArray(listOf(JsonPrimitive(0))))
                put("start_local_time", "22:00")
                put("end_local_time", "07:00")
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseScheduleBlock(buildJsonObject {
                put("target", "*")
                put("days_of_week", JsonArray(listOf(JsonPrimitive(1))))
                put("start_local_time", "22:00")
                put("end_local_time", "22:00")
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseScheduleBlock(buildJsonObject {
                put("target", "*")
                put("days_of_week", JsonArray(listOf(JsonPrimitive(1))))
                put("start_local_time", "22:00")
                put("end_local_time", "07:00")
                put("action", "warn")
            })
        }

        // app_block rejects global target and warn action
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseAppBlock(buildJsonObject { put("target", "*") })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseAppBlock(buildJsonObject {
                put("package_id", "com.game.a")
                put("action", "warn")
            })
        }

        // whitelist rejects non-package target and always_allowed=false
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseWhitelist(buildJsonObject { put("category", "games") })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseWhitelist(buildJsonObject {
                put("package_id", "com.edu.app")
                put("always_allowed", false)
            })
        }
    }

    @Test
    fun checkRuleConflictDetectsEnabledSamePackageAppBlockAndWhitelist() {
        val blockRule = rule("r1", RuleTypes.APP_BLOCK, buildJsonObject { put("package_id", "com.game.a") })
        val whiteRule = rule("r2", RuleTypes.WHITELIST, buildJsonObject { put("package_id", "com.game.a") })
        val disabledWhite = whiteRule.copy(enabled = false)
        val otherPkgWhite = rule("r3", RuleTypes.WHITELIST, buildJsonObject { put("package_id", "com.game.b") })

        assertThrows(RuleConflictException::class.java) {
            PolicyEvaluator.checkRuleConflict(whiteRule, listOf(blockRule))
        }
        assertThrows(RuleConflictException::class.java) {
            PolicyEvaluator.checkRuleConflict(blockRule, listOf(whiteRule))
        }
        // Disabled / different package / self-update do NOT conflict
        PolicyEvaluator.checkRuleConflict(disabledWhite, listOf(blockRule))
        PolicyEvaluator.checkRuleConflict(otherPkgWhite, listOf(blockRule))
        PolicyEvaluator.checkRuleConflict(blockRule, listOf(blockRule))
    }

    // --- 2. Tier 1–4 Precedence Tests ---

    @Test
    fun tier1SystemMandatoryWhitelistBeatsAppBlockAndSchedule() {
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_block", RuleTypes.APP_BLOCK, buildJsonObject { put("package_id", "com.yueguard.android") }),
                rule("r_sched", RuleTypes.SCHEDULE_BLOCK, buildJsonObject {
                    put("target", "*")
                    put("days_of_week", JsonArray((1..7).map { JsonPrimitive(it) }))
                    put("start_local_time", "00:00")
                    put("end_local_time", "24:00")
                }),
            )
        )
        val res = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(packageId = "com.yueguard.android", nowUtcMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()),
        )
        assertEquals(Decision.ALLOW, res.decision)
        assertEquals(1, res.tier)
        assertEquals("system_mandatory_whitelist", res.reason)
    }

    @Test
    fun tier2TemporaryGrantOverrideRulesAndFailClosedTargetMatching() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        val exp = formatInstantUtc(nowMs + 600_000L)

        val blockRule = rule("r_block", RuleTypes.APP_BLOCK, buildJsonObject {
            put("package_id", "com.game.a")
            put("action", "hard_block")
        })

        // override_hard_block = false does NOT override Tier 4 app_block
        val normalGrant = TemporaryGrant(
            id = "g1",
            moduleId = MODULE_ID_APP_USAGE,
            overrideHardBlock = false,
            expiresAt = exp,
            payload = buildJsonObject { put("package_id", "com.game.a") },
        )
        val r1 = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blockRule), activeGrants = listOf(normalGrant)),
            EvalInput(packageId = "com.game.a", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, r1.decision)
        assertEquals(4, r1.tier)

        // override_hard_block = true DOES override Tier 4 app_block
        val overrideGrant = normalGrant.copy(id = "g2", overrideHardBlock = true)
        val r2 = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blockRule), activeGrants = listOf(overrideGrant)),
            EvalInput(packageId = "com.game.a", nowUtcMs = nowMs),
        )
        assertEquals(Decision.ALLOW, r2.decision)
        assertEquals(2, r2.tier)
        assertEquals("g2", r2.grantId)
        assertEquals(600L, r2.remainingSec)

        // Normal grant DOES override Tier 6 daily_quota exhaustion
        val quotaRule = rule("r_q", RuleTypes.DAILY_QUOTA, buildJsonObject {
            put("package_id", "com.game.a")
            put("weekday_limit_sec", 60)
        })
        val r3 = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(quotaRule), activeGrants = listOf(normalGrant)),
            EvalInput(packageId = "com.game.a", nowUtcMs = nowMs, packageUsedTodaySec = 120),
        )
        assertEquals(Decision.ALLOW, r3.decision)
        assertEquals(2, r3.tier)

        // Malformed grant target MUST fail-closed (NEVER wildcard!)
        val malformedGrant = TemporaryGrant(
            id = "g_bad",
            moduleId = MODULE_ID_APP_USAGE,
            overrideHardBlock = true,
            expiresAt = exp,
            payload = buildJsonObject {
                put("target", buildJsonObject { put("type", "invalid_type"); put("value", "x") })
            },
        )
        val r4 = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blockRule), activeGrants = listOf(malformedGrant)),
            EvalInput(packageId = "com.game.a", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, r4.decision)
        assertEquals(4, r4.tier)
    }

    @Test
    fun tier3ExplicitWhitelistBeatsCategoryAppBlockAndSchedule() {
        val nowMs = Instant.parse("2026-06-15T23:00:00Z").toEpochMilli()
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_w", RuleTypes.WHITELIST, buildJsonObject { put("package_id", "com.edu.khan") }),
                rule("r_b", RuleTypes.APP_BLOCK, buildJsonObject { put("target", catTarget("education")) }),
                rule("r_s", RuleTypes.SCHEDULE_BLOCK, buildJsonObject {
                    put("target", "*")
                    put("days_of_week", JsonArray((1..7).map { JsonPrimitive(it) }))
                    put("start_local_time", "22:00")
                    put("end_local_time", "07:00")
                }),
            )
        )
        val res = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(packageId = "com.edu.khan", category = "education", nowUtcMs = nowMs),
        )
        assertEquals(Decision.ALLOW, res.decision)
        assertEquals(3, res.tier)
    }

    @Test
    fun tier4AppBlockDeterministicTieBreaker() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_cat_soft", RuleTypes.APP_BLOCK, buildJsonObject {
                    put("target", catTarget("games"))
                    put("action", "soft_block")
                }, priority = 1),
                rule("r_cat_hard_lo", RuleTypes.APP_BLOCK, buildJsonObject {
                    put("target", catTarget("games"))
                    put("action", "hard_block")
                }, priority = 50),
                rule("r_pkg_hard", RuleTypes.APP_BLOCK, buildJsonObject {
                    put("target", pkgTarget("com.game.a"))
                    put("action", "hard_block")
                }, priority = 200),
            )
        )
        // HARD_BLOCK beats SOFT_BLOCK; PACKAGE scope beats CATEGORY scope even with higher priority int!
        val res = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(packageId = "com.game.a", category = "games", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, res.decision)
        assertEquals("r_pkg_hard", res.ruleId)
    }

    // --- 3. Tier 5 Overnight Schedule & Clock-Skew Rollback Immunity ---

    @Test
    fun tier5OvernightScheduleWrapAndClockSkewRollbackImmunity() {
        // Mon..Fri (1..5) 22:00 - 07:00
        val bedtimeRule = rule("r_bed", RuleTypes.SCHEDULE_BLOCK, buildJsonObject {
            put("target", "*")
            put("days_of_week", JsonArray((1..5).map { JsonPrimitive(it) }))
            put("start_local_time", "22:00")
            put("end_local_time", "07:00")
            put("label", "School Bedtime")
        })
        val bundle = PolicyBundle(rules = listOf(bedtimeRule))

        // 2026-06-15 is Monday (ISO 1).
        // Mon 22:30 UTC -> blocked (evening leg)
        val mon2230 = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.a", nowUtcMs = Instant.parse("2026-06-15T22:30:00Z").toEpochMilli()),
        )
        assertEquals(Decision.HARD_BLOCK, mon2230.decision)
        assertEquals(5, mon2230.tier)
        assertEquals("School Bedtime", mon2230.reason)
        assertEquals(8 * 3600L + 30 * 60L, mon2230.nextDeadlineSec)

        // Tue 06:30 UTC -> blocked (Mon carryover morning leg)
        val tue0630 = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.a", nowUtcMs = Instant.parse("2026-06-16T06:30:00Z").toEpochMilli()),
        )
        assertEquals(Decision.HARD_BLOCK, tue0630.decision)
        assertEquals(30 * 60L, tue0630.nextDeadlineSec)

        // Sat 06:30 UTC (2026-06-20) -> blocked via Friday (5) carryover!
        val sat0630 = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.a", nowUtcMs = Instant.parse("2026-06-20T06:30:00Z").toEpochMilli()),
        )
        assertEquals(Decision.HARD_BLOCK, sat0630.decision)

        // Mon 06:30 UTC -> ALLOWED (Sunday=7 not in 1..5!)
        val mon0630 = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.a", nowUtcMs = Instant.parse("2026-06-15T06:30:00Z").toEpochMilli()),
        )
        assertEquals(Decision.ALLOW, mon0630.decision)

        // Sat 22:30 UTC -> ALLOWED (Saturday=6 not in 1..5)
        val sat2230 = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.a", nowUtcMs = Instant.parse("2026-06-20T22:30:00Z").toEpochMilli()),
        )
        assertEquals(Decision.ALLOW, sat2230.decision)

        // Clock rollback attack: device rolls clock back -2h to 20:30 when real server time is 22:30 -> serverSkewMs = -7_200_000L
        val rolledBack = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(
                packageId = "com.game.a",
                nowUtcMs = Instant.parse("2026-06-15T20:30:00Z").toEpochMilli(),
                serverSkewMs = -7_200_000L,
            ),
        )
        assertEquals(Decision.HARD_BLOCK, rolledBack.decision)
        assertEquals(5, rolledBack.tier)
    }

    // --- 4. Tier 6 Daily Quota (Weekday/Weekend, AppGroup) & Tier 7 Session Limit + Cooldown ---

    @Test
    fun tier6DailyQuotaWeekdayVsWeekendAndAppGroupResolution() {
        val quotaRule = rule("r_grp_q", RuleTypes.DAILY_QUOTA, buildJsonObject {
            put("target", groupTarget("grp_games"))
            put("weekday_limit_sec", 1800)
            put("weekend_limit_sec", 3600)
            put("action", "hard_block")
        })
        val bundle = PolicyBundle(rules = listOf(quotaRule))

        // Monday (weekday) with 2000s used -> blocked!
        val monRes = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(
                packageId = "com.game.a",
                nowUtcMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli(),
                groupUsedTodaySec = mapOf("grp_games" to 2000L),
                appGroups = mapOf("grp_games" to listOf("com.game.a", "com.game.b")),
            ),
        )
        assertEquals(Decision.HARD_BLOCK, monRes.decision)
        assertEquals(6, monRes.tier)

        // Saturday (weekend) with 2000s used -> allowed (1600s remaining)!
        val satRes = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(
                packageId = "com.game.a",
                nowUtcMs = Instant.parse("2026-06-20T12:00:00Z").toEpochMilli(),
                groupUsedTodaySec = mapOf("grp_games" to 2000L),
                appGroups = mapOf("grp_games" to listOf("com.game.a", "com.game.b")),
            ),
        )
        assertEquals(Decision.ALLOW, satRes.decision)
        assertEquals(1600L, satRes.remainingSec)
        assertEquals(1600L, satRes.nextDeadlineSec)
    }

    @Test
    fun tier7SessionLimitExhaustionCooldownAndTier6WarnOrdering() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_t6_warn", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("package_id", "com.game.a")
                    put("weekday_limit_sec", 100)
                    put("action", "warn")
                }),
                rule("r_t7_sess", RuleTypes.SESSION_LIMIT, buildJsonObject {
                    put("package_id", "com.game.a")
                    put("max_continuous_sec", 300)
                    put("cooldown_sec", 600)
                    put("action", "hard_block")
                }),
            )
        )
        // Both Tier 6 (WARN) and Tier 7 (HARD_BLOCK) exhausted -> Tier 7 HARD_BLOCK beats Tier 6 WARN!
        val resExhausted = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(
                packageId = "com.game.a",
                nowUtcMs = nowMs,
                packageUsedTodaySec = 150,
                continuousSessionSec = 300,
            ),
        )
        assertEquals(Decision.HARD_BLOCK, resExhausted.decision)
        assertEquals(7, resExhausted.tier)
        assertEquals("session_limit_exhausted", resExhausted.reason)
        assertEquals(600L, resExhausted.cooldownSec)

        // Active cooldown blocks even when continuousSessionSec == 0
        val resCooldown = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(
                packageId = "com.game.a",
                nowUtcMs = nowMs,
                continuousSessionSec = 0,
                cooldownUntilByRuleMs = mapOf("r_t7_sess" to nowMs + 120_000L),
            ),
        )
        assertEquals(Decision.HARD_BLOCK, resCooldown.decision)
        assertEquals(7, resCooldown.tier)
        assertEquals("session_cooldown", resCooldown.reason)
        assertEquals(120L, resCooldown.cooldownSec)
    }

    // --- 5. Tier 8 Warning Threshold (No Backward Firing!) & Effective Daily Limit ---

    @Test
    fun tier8WarnThresholdFiresOnceAndNeverFiresLooserThresholdRetroactively() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_q", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("package_id", "com.game.a")
                    put("weekday_limit_sec", 1000)
                    put("warn_thresholds_sec", JsonArray(listOf(JsonPrimitive(300), JsonPrimitive(60), JsonPrimitive(30))))
                    put("action", "hard_block")
                }),
            )
        )

        // 500s used -> 500s remaining -> ALLOW with nextDeadlineSec = 500 - 300 = 200s!
        val rAllow = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.a", nowUtcMs = nowMs, packageUsedTodaySec = 500),
        )
        assertEquals(Decision.ALLOW, rAllow.decision)
        assertEquals(9, rAllow.tier)
        assertEquals(200L, rAllow.nextDeadlineSec)

        // Jump directly to 950s used -> 50s remaining -> tightest crossed threshold is 60s (NOT 300s)
        val rJump = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.a", nowUtcMs = nowMs, packageUsedTodaySec = 950),
        )
        assertEquals(Decision.WARN, rJump.decision)
        assertEquals(8, rJump.tier)
        assertEquals(60L, rJump.warnThresholdSec)
        assertEquals("r_q:60", rJump.warnKey)
        assertEquals(20L, rJump.nextDeadlineSec) // 50 - 30 = 20s until next threshold!

        // After firing r_q:60, re-evaluating at 45s remaining MUST return ALLOW (NEVER fire looser 300s backwards!)
        val rNoBackward = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(
                packageId = "com.game.a",
                nowUtcMs = nowMs,
                packageUsedTodaySec = 955,
                firedWarnings = setOf("r_q:60"),
            ),
        )
        assertEquals(Decision.ALLOW, rNoBackward.decision)
        assertEquals(9, rNoBackward.tier)
        assertEquals(15L, rNoBackward.nextDeadlineSec) // 45 - 30 = 15s!
    }

    @Test
    fun computeEffectiveDailyLimitSecRespectsWhitelistAndMinimumQuota() {
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r1", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("category", "games")
                    put("weekday_limit_sec", 3600)
                    put("weekend_limit_sec", 7200)
                }),
                rule("r2", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("package_id", "com.game.a")
                    put("weekday_limit_sec", 1800)
                    put("weekend_limit_sec", 5400)
                }),
                rule("r3", RuleTypes.WHITELIST, buildJsonObject { put("package_id", "com.game.vip") }),
            )
        )
        assertEquals(1800L, PolicyEvaluator.computeEffectiveDailyLimitSec("com.game.a", "games", false, bundle))
        assertEquals(5400L, PolicyEvaluator.computeEffectiveDailyLimitSec("com.game.a", "games", true, bundle))
        assertNull(PolicyEvaluator.computeEffectiveDailyLimitSec("com.game.vip", "games", false, bundle))
        assertNull(PolicyEvaluator.computeEffectiveDailyLimitSec("com.yueguard.android", "games", false, bundle))
    }

    // --- 6. Iteration 2 B3 & B8 Go Parity & Security Fail-Closed Regression Tests ---

    @Test
    fun tier2GrantMatchesFailsClosedOnNonStringShorthandTargetFields() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        val exp = formatInstantUtc(nowMs + 600_000L)
        val blockRule = rule("r_blk", RuleTypes.APP_BLOCK, buildJsonObject {
            put("package_id", "com.game.a")
            put("action", "hard_block")
        })

        val malformedPayloads = listOf(
            buildJsonObject { put("package_id", 12345) },
            buildJsonObject { put("package_id", JsonArray(listOf(JsonPrimitive("com.game.a")))) },
            buildJsonObject { put("app_group_id", buildJsonObject { put("id", "grp") }) },
            buildJsonObject { put("category", true) },
        )

        for ((idx, badPayload) in malformedPayloads.withIndex()) {
            val badGrant = TemporaryGrant(
                id = "g_malformed_$idx",
                moduleId = MODULE_ID_APP_USAGE,
                overrideHardBlock = true,
                expiresAt = exp,
                payload = badPayload,
            )
            val res = PolicyEvaluator.evaluate(
                PolicyBundle(rules = listOf(blockRule), activeGrants = listOf(badGrant)),
                EvalInput(packageId = "com.game.a", category = "games", nowUtcMs = nowMs),
            )
            assertEquals("Malformed grant payload #$idx MUST fail closed (not wildcard ALLOW!)", Decision.HARD_BLOCK, res.decision)
            assertEquals("Malformed grant payload #$idx MUST hit Tier 4 app_block", 4, res.tier)
            assertEquals("r_blk", res.ruleId)
        }
    }

    @Test
    fun tier1SystemMandatoryWhitelistMatchesGoExactNinePackages() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        assertEquals(9, DEFAULT_SYSTEM_MANDATORY_WHITELIST.size)
        assertEquals(false, "com.android.apps.nexuslauncher" in DEFAULT_SYSTEM_MANDATORY_WHITELIST)
        assertEquals(true, "com.google.android.apps.nexuslauncher" in DEFAULT_SYSTEM_MANDATORY_WHITELIST)

        val blockFakeLauncher = rule("r1", RuleTypes.APP_BLOCK, buildJsonObject {
            put("package_id", "com.android.apps.nexuslauncher")
            put("action", "hard_block")
        })
        val resNonSystem = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blockFakeLauncher)),
            EvalInput(packageId = "com.android.apps.nexuslauncher", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, resNonSystem.decision)
        assertEquals(4, resNonSystem.tier)

        val blockRealLauncher = rule("r2", RuleTypes.APP_BLOCK, buildJsonObject {
            put("package_id", "com.google.android.apps.nexuslauncher")
            put("action", "hard_block")
        })
        val resRealSystem = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blockRealLauncher)),
            EvalInput(packageId = "com.google.android.apps.nexuslauncher", nowUtcMs = nowMs),
        )
        assertEquals(Decision.ALLOW, resRealSystem.decision)
        assertEquals(1, resRealSystem.tier)
    }

    @Test
    fun parseRuleTargetAndDailyQuotaMatchGoParityVectorsP23ToP27() {
        // p23: empty shorthand with canonical target -> invalid (Go rules.go:225-227)
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseRuleTarget(buildJsonObject {
                put("target", pkgTarget("com.a"))
                put("package_id", "")
            })
        }

        // p24: empty shorthand with other shorthand -> invalid
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseRuleTarget(buildJsonObject {
                put("package_id", "")
                put("category", "games")
            })
        }

        // p25: flat target_value + conflicting target_id -> valid, uses target_value (Go rules.go:193-201)
        val p25 = PolicyEvaluator.parseRuleTarget(buildJsonObject {
            put("target_type", "package")
            put("target_value", "com.a")
            put("target_id", "com.b")
        })
        assertEquals(TargetType.PACKAGE, p25.type)
        assertEquals("com.a", p25.value)

        // p26: flat empty target_value + target_id -> invalid (does NOT fall back to target_id)
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseRuleTarget(buildJsonObject {
                put("target_type", "package")
                put("target_value", "")
                put("target_id", "com.a")
            })
        }

        // p27: weekday_limit_sec + weekend_limit_sec present -> bad daily_limit_sec ignored (Go rules.go:405-435)
        val p27 = PolicyEvaluator.parseDailyQuota(buildJsonObject {
            put("package_id", "com.a")
            put("weekday_limit_sec", 60)
            put("weekend_limit_sec", 120)
            put("daily_limit_sec", "not_int")
        })
        assertEquals(60L, p27.weekdayLimitSec)
        assertEquals(120L, p27.weekendLimitSec)
    }

    @Test
    fun extractExtensionAppGroupsFailsClosedAllOrNothingOnPartialMalformedMap() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        val groupBlock = rule("r_grp", RuleTypes.APP_BLOCK, buildJsonObject {
            put("app_group_id", "g_good")
            put("action", "hard_block")
        })

        // Partial malformed app_groups -> Go json.Unmarshal fails all-or-nothing -> ALLOW Tier 9!
        val malformedBundle = PolicyBundle(
            rules = listOf(groupBlock),
            extensionConfigs = mapOf(
                MODULE_ID_APP_USAGE to buildJsonObject {
                    put("app_groups", buildJsonObject {
                        put("g_good", JsonArray(listOf(JsonPrimitive("com.game.alpha"))))
                        put("g_bad", "not_an_array")
                    })
                }
            ),
        )
        val resMalformed = PolicyEvaluator.evaluate(
            malformedBundle,
            EvalInput(packageId = "com.game.alpha", nowUtcMs = nowMs),
        )
        assertEquals(Decision.ALLOW, resMalformed.decision)
        assertEquals(9, resMalformed.tier)

        // Valid app_groups -> HARD_BLOCK Tier 4!
        val validBundle = PolicyBundle(
            rules = listOf(groupBlock),
            extensionConfigs = mapOf(
                MODULE_ID_APP_USAGE to buildJsonObject {
                    put("app_groups", buildJsonObject {
                        put("g_good", JsonArray(listOf(JsonPrimitive("com.game.alpha"))))
                    })
                }
            ),
        )
        val resValid = PolicyEvaluator.evaluate(
            validBundle,
            EvalInput(packageId = "com.game.alpha", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, resValid.decision)
        assertEquals(4, resValid.tier)
    }

    @Test
    fun parseStringListAndEvaluateMatchGoParityForJsonNullElementsInPackages() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()

        // 1. Top-level packages array with JSON null element -> valid & evaluates to HARD_BLOCK Tier 4
        val topNullPayload = buildJsonObject {
            put("app_group_id", "grp1")
            put("packages", JsonArray(listOf(JsonPrimitive("com.a"), JsonNull)))
            put("action", "hard_block")
        }
        val parsedTop = PolicyEvaluator.parseAppBlock(topNullPayload)
        assertEquals(TargetType.APP_GROUP, parsedTop.target.type)
        assertEquals("grp1", parsedTop.target.value)
        assertEquals(listOf("com.a"), parsedTop.target.packages)

        val topRule = rule("r_null_top", RuleTypes.APP_BLOCK, topNullPayload)
        PolicyEvaluator.validateRule(topRule)
        val resTop = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(topRule)),
            EvalInput(packageId = "com.a", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, resTop.decision)
        assertEquals(4, resTop.tier)
        assertEquals("r_null_top", resTop.ruleId)

        // 2. Nested target.packages array with JSON null element -> valid & evaluates to HARD_BLOCK Tier 4
        val nestedNullPayload = buildJsonObject {
            put(
                "target",
                buildJsonObject {
                    put("type", "app_group")
                    put("value", "grp1")
                    put("packages", JsonArray(listOf(JsonPrimitive("com.a"), JsonNull)))
                },
            )
            put("action", "hard_block")
        }
        val parsedNested = PolicyEvaluator.parseAppBlock(nestedNullPayload)
        assertEquals(listOf("com.a"), parsedNested.target.packages)

        val nestedRule = rule("r_null_nested", RuleTypes.APP_BLOCK, nestedNullPayload)
        PolicyEvaluator.validateRule(nestedRule)
        val resNested = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(nestedRule)),
            EvalInput(packageId = "com.a", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, resNested.decision)
        assertEquals(4, resNested.tier)
        assertEquals("r_null_nested", resNested.ruleId)

        // 3. All-null packages array -> valid empty list (matches Go sanitizePackages)
        val allNullParsed = PolicyEvaluator.parseAppBlock(
            buildJsonObject {
                put("app_group_id", "grp1")
                put("packages", JsonArray(listOf(JsonNull, JsonNull)))
                put("action", "hard_block")
            }
        )
        assertEquals(emptyList<String>(), allNullParsed.target.packages)

        // 4. Non-null non-string elements MUST STILL be rejected in both packages & target.packages!
        val invalidElements = listOf(
            JsonPrimitive(123),
            JsonPrimitive(true),
            buildJsonObject { put("k", "v") },
            JsonArray(emptyList()),
        )
        for (badEl in invalidElements) {
            assertThrows(RuleValidationException::class.java) {
                PolicyEvaluator.parseAppBlock(
                    buildJsonObject {
                        put("app_group_id", "grp1")
                        put("packages", JsonArray(listOf(JsonPrimitive("com.a"), badEl)))
                        put("action", "hard_block")
                    }
                )
            }
            assertThrows(RuleValidationException::class.java) {
                PolicyEvaluator.parseAppBlock(
                    buildJsonObject {
                        put(
                            "target",
                            buildJsonObject {
                                put("type", "app_group")
                                put("value", "grp1")
                                put("packages", JsonArray(listOf(JsonPrimitive("com.a"), badEl)))
                            },
                        )
                        put("action", "hard_block")
                    }
                )
            }
        }
    }

    @Test
    fun tier6AndTier7WarnExhaustionPreserveTighterNextDeadlineSec() {
        // 2026-12-14 06:00:00 UTC == Monday 14:00:00 UTC+8 (ISO weekday 1)
        val monUtcMs = Instant.parse("2026-12-14T06:00:00Z").toEpochMilli()

        // Tier 7 warn (cooldown=0) + daily_quota hard_block (2s remaining) -> nextDeadlineSec MUST be 2!
        val t7Bundle = PolicyBundle(
            rules = listOf(
                rule(
                    "r_sess_warn",
                    RuleTypes.SESSION_LIMIT,
                    buildJsonObject {
                        put("package_id", "com.warnclobber.app")
                        put("max_continuous_sec", 1)
                        put("cooldown_sec", 0)
                        put("action", "warn")
                    },
                ),
                rule(
                    "r_dq_hard",
                    RuleTypes.DAILY_QUOTA,
                    buildJsonObject {
                        put("package_id", "com.warnclobber.app")
                        put("weekday_limit_sec", 3)
                        put("weekend_limit_sec", 3)
                        put("action", "hard_block")
                    },
                ),
            ),
        )
        val res7 = PolicyEvaluator.evaluate(
            t7Bundle,
            EvalInput(
                packageId = "com.warnclobber.app",
                nowUtcMs = monUtcMs,
                timezoneOffsetMin = 480,
                packageUsedTodaySec = 1L,
                continuousSessionSec = 1L,
            ),
        )
        assertEquals(Decision.WARN, res7.decision)
        assertEquals(7, res7.tier)
        assertEquals("r_sess_warn", res7.ruleId)
        assertEquals(2L, res7.nextDeadlineSec)

        // Tier 6 warn exhausted + upcoming schedule_block at 14:05 (300s away) -> nextDeadlineSec MUST be 300!
        val t6Bundle = PolicyBundle(
            rules = listOf(
                rule(
                    "r_dq_warn",
                    RuleTypes.DAILY_QUOTA,
                    buildJsonObject {
                        put("package_id", "com.warnclobber.t6")
                        put("weekday_limit_sec", 10)
                        put("weekend_limit_sec", 10)
                        put("action", "warn")
                    },
                ),
                rule(
                    "r_sched_upcoming",
                    RuleTypes.SCHEDULE_BLOCK,
                    buildJsonObject {
                        put("package_id", "com.warnclobber.t6")
                        put("days_of_week", JsonArray(listOf(JsonPrimitive(1))))
                        put("start_local_time", "14:05")
                        put("end_local_time", "15:00")
                        put("action", "hard_block")
                    },
                ),
            ),
        )
        val res6 = PolicyEvaluator.evaluate(
            t6Bundle,
            EvalInput(
                packageId = "com.warnclobber.t6",
                nowUtcMs = monUtcMs,
                timezoneOffsetMin = 480,
                packageUsedTodaySec = 10L,
            ),
        )
        assertEquals(Decision.WARN, res6.decision)
        assertEquals(6, res6.tier)
        assertEquals("r_dq_warn", res6.ruleId)
        assertEquals(300L, res6.nextDeadlineSec)
    }
}

