package com.yueguard.android.engine

import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.PolicyRule
import com.yueguard.android.net.TemporaryGrant
import com.yueguard.android.net.formatInstantUtc
import java.time.Instant
import java.time.LocalDate
import kotlinx.serialization.json.JsonArray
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

    private fun pkgsTarget(vararg pkgs: String) = buildJsonObject {
        put("type", "packages")
        put("packages", JsonArray(pkgs.map { JsonPrimitive(it) }))
    }

    private fun groupTarget(gid: String, inlinePkgs: List<String> = emptyList()) = buildJsonObject {
        put("type", "app_group")
        put("value", gid)
        if (inlinePkgs.isNotEmpty()) {
            put("packages", JsonArray(inlinePkgs.map { JsonPrimitive(it) }))
        }
    }

    @Test
    fun parseRuleTargetSupportsMultiPackagesAndRejectsCategoryAndConflicts() {
        val tGlobal = PolicyEvaluator.parseRuleTarget(buildJsonObject { put("target", "*") })
        assertEquals(TargetType.GLOBAL, tGlobal.type)
        assertEquals("*", tGlobal.value)

        val tPkgs = PolicyEvaluator.parseRuleTarget(buildJsonObject {
            put("target", pkgsTarget("com.game.a", "com.game.b", "com.game.a"))
        })
        assertEquals(TargetType.PACKAGES, tPkgs.type)
        assertEquals(listOf("com.game.a", "com.game.b"), tPkgs.packages)

        val tShortPkgs = PolicyEvaluator.parseRuleTarget(buildJsonObject {
            put("packages", JsonArray(listOf(JsonPrimitive("com.x"), JsonPrimitive("com.y"))))
        })
        assertEquals(TargetType.PACKAGES, tShortPkgs.type)
        assertEquals(listOf("com.x", "com.y"), tShortPkgs.packages)

        // Category target MUST be rejected
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseRuleTarget(buildJsonObject {
                put("target", buildJsonObject {
                    put("type", "category")
                    put("value", "games")
                })
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseRuleTarget(buildJsonObject {
                put("category", "games")
            })
        }

        // Empty packages target rejected
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseRuleTarget(buildJsonObject {
                put("target", buildJsonObject {
                    put("type", "packages")
                    put("packages", JsonArray(emptyList()))
                })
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
    fun validatesAllFourRuleSchemasAndRejectsRemovedRuleTypes() {
        val al = PolicyEvaluator.parseAllowlist(buildJsonObject {
            put("target", pkgsTarget("com.edu.dict", "com.tencent.mm"))
            put("days_of_week", JsonArray(listOf(JsonPrimitive(1), JsonPrimitive(5))))
            put("start_local_time", "19:00")
            put("end_local_time", "21:00")
            put("effective_from", "2026-06-15")
            put("effective_to", "2026-06-20")
            put("bypass_quotas", false)
            put("label", "晚自习放行")
        })
        assertEquals(false, al.bypassQuotas)
        assertEquals(true, al.schedule.hasTimeWindow)
        assertEquals("2026-06-15", al.dateRange.effectiveFrom)

        val bl = PolicyEvaluator.parseBlocklist(buildJsonObject {
            put("target", "*")
            put("start_local_time", "22:00")
            put("end_local_time", "07:00")
            put("action", "hard_block")
        })
        assertEquals(TargetType.GLOBAL, bl.target.type)
        assertEquals(RuleAction.HARD_BLOCK, bl.action)

        val dq = PolicyEvaluator.parseDailyQuota(buildJsonObject {
            put("target", pkgsTarget("com.game.a", "com.game.b"))
            put("quota_mode", "per_app")
            put("weekday_limit_sec", 1800)
            put("weekend_limit_sec", 3600)
            put("action", "hard_block")
        })
        assertEquals(QuotaMode.PER_APP, dq.quotaMode)
        assertEquals(1800L, dq.weekdayLimitSec)
        assertEquals(3600L, dq.weekendLimitSec)

        // Legacy rule types rejected
        for (legacy in listOf("app_block", "schedule_block", "whitelist")) {
            assertThrows(RuleValidationException::class.java) {
                PolicyEvaluator.validateRule(
                    rule("r_legacy", legacy, buildJsonObject { put("package_id", "com.game.a") }),
                )
            }
        }

        // Invalid effective date ordering rejected
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseBlocklist(buildJsonObject {
                put("target", "*")
                put("effective_from", "2026-06-20")
                put("effective_to", "2026-06-15")
            })
        }

        // Invalid time formats rejected
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseBlocklist(buildJsonObject {
                put("target", "*")
                put("start_local_time", "+1:00")
                put("end_local_time", "07:00")
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseBlocklist(buildJsonObject {
                put("target", "*")
                put("start_local_time", "22:00")
            })
        }
        assertThrows(RuleValidationException::class.java) {
            PolicyEvaluator.parseBlocklist(buildJsonObject {
                put("target", "*")
                put("action", "warn")
            })
        }
    }

    @Test
    fun tier1SystemMandatoryWhitelistMatchesExactNinePackages() {
        val nowMs = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        assertEquals(9, DEFAULT_SYSTEM_MANDATORY_WHITELIST.size)
        assertEquals(false, "com.android.apps.nexuslauncher" in DEFAULT_SYSTEM_MANDATORY_WHITELIST)
        assertEquals(true, "com.google.android.apps.nexuslauncher" in DEFAULT_SYSTEM_MANDATORY_WHITELIST)

        val blockAll = rule("r1", RuleTypes.BLOCKLIST, buildJsonObject {
            put("target", "*")
            put("action", "hard_block")
        }, priority = 1000)

        val resNonSystem = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blockAll)),
            EvalInput(packageId = "com.android.apps.nexuslauncher", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, resNonSystem.decision)
        assertEquals(3, resNonSystem.tier)

        val resRealSystem = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blockAll)),
            EvalInput(packageId = "com.google.android.apps.nexuslauncher", nowUtcMs = nowMs),
        )
        assertEquals(Decision.ALLOW, resRealSystem.decision)
        assertEquals(1, resRealSystem.tier)
    }

    @Test
    fun tier2TemporaryGrantRespectsOverrideHardBlock() {
        val nowMs = Instant.parse("2026-06-15T06:00:00Z").toEpochMilli()
        val blk = rule("r_blk", RuleTypes.BLOCKLIST, buildJsonObject {
            put("target", pkgsTarget("com.game.a"))
            put("action", "hard_block")
        })

        val normalGrant = TemporaryGrant(
            id = "grt_1",
            moduleId = MODULE_ID_APP_USAGE,
            overrideHardBlock = false,
            expiresAt = formatInstantUtc(nowMs + 600_000L),
            payload = buildJsonObject { put("package_id", "com.game.a") },
        )
        val resBlocked = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blk), activeGrants = listOf(normalGrant)),
            EvalInput(packageId = "com.game.a", nowUtcMs = nowMs),
        )
        assertEquals(Decision.HARD_BLOCK, resBlocked.decision)
        assertEquals(3, resBlocked.tier)

        val overrideGrant = normalGrant.copy(id = "grt_2", overrideHardBlock = true)
        val resAllowed = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blk), activeGrants = listOf(overrideGrant)),
            EvalInput(packageId = "com.game.a", nowUtcMs = nowMs),
        )
        assertEquals(Decision.ALLOW, resAllowed.decision)
        assertEquals(2, resAllowed.tier)
        assertEquals(600L, resAllowed.remainingSec)
    }

    @Test
    fun tier3AllowlistAndBlocklistResolveByHigherPriorityAndTieFavorsBlocklist() {
        val nowMs = Instant.parse("2026-06-15T06:00:00Z").toEpochMilli() // Mon 14:00 UTC+8
        val blkLow = rule("r_blk_low", RuleTypes.BLOCKLIST, buildJsonObject {
            put("target", "*")
            put("action", "hard_block")
            put("label", "全天黑名单")
        }, priority = 100)
        val alwHigh = rule("r_alw_high", RuleTypes.ALLOWLIST, buildJsonObject {
            put("target", pkgsTarget("com.edu.dict", "com.tencent.mm"))
            put("bypass_quotas", true)
            put("label", "白名单放行")
        }, priority = 200)

        val resAllow = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blkLow, alwHigh)),
            EvalInput(packageId = "com.edu.dict", nowUtcMs = nowMs, timezoneOffsetMin = 480),
        )
        assertEquals(Decision.ALLOW, resAllow.decision)
        assertEquals(3, resAllow.tier)
        assertEquals("r_alw_high", resAllow.ruleId)

        // Equal priority (100 == 100) -> blocklist wins!
        val alwTie = alwHigh.copy(id = "r_alw_tie", ruleId = "r_alw_tie", priority = 100)
        val resTie = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blkLow, alwTie)),
            EvalInput(packageId = "com.edu.dict", nowUtcMs = nowMs, timezoneOffsetMin = 480),
        )
        assertEquals(Decision.HARD_BLOCK, resTie.decision)
        assertEquals(3, resTie.tier)
        assertEquals("r_blk_low", resTie.ruleId)

        // Higher-priority scheduled blocklist (300) beats allowlist (200)!
        val blkExam = rule("r_blk_exam", RuleTypes.BLOCKLIST, buildJsonObject {
            put("target", pkgsTarget("com.edu.dict"))
            put("days_of_week", JsonArray(listOf(JsonPrimitive(1))))
            put("start_local_time", "14:00")
            put("end_local_time", "15:00")
            put("action", "hard_block")
        }, priority = 300)
        val resBlockWins = PolicyEvaluator.evaluate(
            PolicyBundle(rules = listOf(blkLow, alwHigh, blkExam)),
            EvalInput(packageId = "com.edu.dict", nowUtcMs = nowMs, timezoneOffsetMin = 480),
        )
        assertEquals(Decision.HARD_BLOCK, resBlockWins.decision)
        assertEquals("r_blk_exam", resBlockWins.ruleId)
        assertEquals(3600L, resBlockWins.nextDeadlineSec)
    }

    @Test
    fun tier3AllowlistWithoutBypassQuotasRespectsDailyQuota() {
        val nowMs = Instant.parse("2026-06-15T06:00:00Z").toEpochMilli() // Mon 14:00 UTC+8
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_blk", RuleTypes.BLOCKLIST, buildJsonObject { put("target", "*") }, priority = 100),
                rule("r_alw", RuleTypes.ALLOWLIST, buildJsonObject {
                    put("target", pkgsTarget("com.game.a"))
                    put("start_local_time", "13:30")
                    put("end_local_time", "14:30")
                    put("bypass_quotas", false)
                }, priority = 200),
                rule("r_dq", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("target", pkgsTarget("com.game.a"))
                    put("weekday_limit_sec", 1800)
                    put("weekend_limit_sec", 1800)
                }),
            ),
        )

        val resAllowed = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(packageId = "com.game.a", nowUtcMs = nowMs, timezoneOffsetMin = 480, packageUsedTodaySec = 1200L),
        )
        assertEquals(Decision.ALLOW, resAllowed.decision)
        assertEquals(600L, resAllowed.remainingSec)

        val resExhausted = PolicyEvaluator.evaluate(
            bundle,
            EvalInput(packageId = "com.game.a", nowUtcMs = nowMs, timezoneOffsetMin = 480, packageUsedTodaySec = 1800L),
        )
        assertEquals(Decision.HARD_BLOCK, resExhausted.decision)
        assertEquals(4, resExhausted.tier)
        assertEquals("r_dq", resExhausted.ruleId)
    }

    @Test
    fun temporaryRuleEffectiveDatesAndOvernightCarryover() {
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_temp", RuleTypes.BLOCKLIST, buildJsonObject {
                    put("target", pkgsTarget("com.game.a"))
                    put("effective_from", "2026-06-16")
                    put("effective_to", "2026-06-17")
                    put("start_local_time", "22:00")
                    put("end_local_time", "07:00")
                    put("action", "hard_block")
                }),
            ),
        )

        // Jun 15 23:00 UTC+8 -> before effective_from -> ALLOW
        val beforeMs = Instant.parse("2026-06-15T15:00:00Z").toEpochMilli()
        val resBefore = PolicyEvaluator.evaluate(bundle, EvalInput("com.game.a", beforeMs, timezoneOffsetMin = 480))
        assertEquals(Decision.ALLOW, resBefore.decision)
        assertEquals(23 * 3600L, resBefore.nextDeadlineSec)

        // Jun 16 22:30 UTC+8 -> active -> HARD_BLOCK
        val activeMs = Instant.parse("2026-06-16T14:30:00Z").toEpochMilli()
        val resActive = PolicyEvaluator.evaluate(bundle, EvalInput("com.game.a", activeMs, timezoneOffsetMin = 480))
        assertEquals(Decision.HARD_BLOCK, resActive.decision)

        // Jun 18 06:30 UTC+8 -> carryover from Jun 17 -> HARD_BLOCK (1800s left)
        val carryoverMs = Instant.parse("2026-06-17T22:30:00Z").toEpochMilli()
        val resCarry = PolicyEvaluator.evaluate(bundle, EvalInput("com.game.a", carryoverMs, timezoneOffsetMin = 480))
        assertEquals(Decision.HARD_BLOCK, resCarry.decision)
        assertEquals(1800L, resCarry.nextDeadlineSec)

        // Jun 18 22:30 UTC+8 -> expired -> ALLOW (nextDeadlineSec == 0)
        val expiredMs = Instant.parse("2026-06-18T14:30:00Z").toEpochMilli()
        val resExpired = PolicyEvaluator.evaluate(bundle, EvalInput("com.game.a", expiredMs, timezoneOffsetMin = 480))
        assertEquals(Decision.ALLOW, resExpired.decision)
        assertEquals(0L, resExpired.nextDeadlineSec)
    }

    @Test
    fun tier4DailyQuotaPerAppVsSharedAndAnyExhaustedBlocks() {
        val nowMs = Instant.parse("2026-06-15T06:00:00Z").toEpochMilli()
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_per", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("target", pkgsTarget("com.game.a", "com.game.b"))
                    put("quota_mode", "per_app")
                    put("weekday_limit_sec", 1800)
                    put("weekend_limit_sec", 1800)
                }),
                rule("r_shared", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("target", pkgsTarget("com.game.a", "com.game.b"))
                    put("quota_mode", "shared")
                    put("weekday_limit_sec", 2700)
                    put("weekend_limit_sec", 2700)
                }),
            ),
        )

        // game.a=1800, game.b=0 -> per_app blocks game.a, game.b allowed with 900s left (from shared)
        val used1 = mapOf("com.game.a" to 1800L, "com.game.b" to 0L)
        val resA = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.a", nowMs, timezoneOffsetMin = 480, packageUsedTodaySec = 1800L, packageUsedTodayMap = used1),
        )
        assertEquals(Decision.HARD_BLOCK, resA.decision)
        assertEquals("r_per", resA.ruleId)

        val resB = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.game.b", nowMs, timezoneOffsetMin = 480, packageUsedTodaySec = 0L, packageUsedTodayMap = used1),
        )
        assertEquals(Decision.ALLOW, resB.decision)
        assertEquals(900L, resB.remainingSec)

        // game.a=1200, game.b=1500 -> shared pool 2700 exhausted -> BOTH blocked!
        val used2 = mapOf("com.game.a" to 1200L, "com.game.b" to 1500L)
        for (pkg in listOf("com.game.a", "com.game.b")) {
            val res = PolicyEvaluator.evaluate(
                bundle,
                EvalInput(pkg, nowMs, timezoneOffsetMin = 480, packageUsedTodaySec = used2[pkg]!!, packageUsedTodayMap = used2),
            )
            assertEquals(Decision.HARD_BLOCK, res.decision)
            assertEquals("r_shared", res.ruleId)
        }
    }

    @Test
    fun computeEffectiveDailyLimitSecRespectsTempDatesAndAllowlistPriority() {
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r1", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("target", pkgsTarget("com.game.a", "com.game.vip"))
                    put("weekday_limit_sec", 1800)
                    put("weekend_limit_sec", 5400)
                }),
                rule("r2", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("target", "*")
                    put("effective_from", "2026-06-15")
                    put("effective_to", "2026-06-15")
                    put("weekday_limit_sec", 900)
                    put("weekend_limit_sec", 900)
                }),
                rule("r3", RuleTypes.ALLOWLIST, buildJsonObject {
                    put("target", pkgsTarget("com.game.vip"))
                    put("bypass_quotas", true)
                }, priority = 200),
            ),
        )

        // On 2026-06-15 (Mon): temp global quota 900s applies -> min(1800, 900) = 900
        assertEquals(900L, PolicyEvaluator.computeEffectiveDailyLimitSec("com.game.a", LocalDate.of(2026, 6, 15), bundle))
        // On 2026-06-16 (Tue): temp quota expired -> 1800
        assertEquals(1800L, PolicyEvaluator.computeEffectiveDailyLimitSec("com.game.a", LocalDate.of(2026, 6, 16), bundle))
        // On 2026-06-20 (Sat): weekend limit -> 5400
        assertEquals(5400L, PolicyEvaluator.computeEffectiveDailyLimitSec("com.game.a", LocalDate.of(2026, 6, 20), bundle))
        // VIP allowlisted -> null
        assertNull(PolicyEvaluator.computeEffectiveDailyLimitSec("com.game.vip", LocalDate.of(2026, 6, 15), bundle))
        // System mandatory whitelist -> null
        assertNull(PolicyEvaluator.computeEffectiveDailyLimitSec("com.yueguard.android", LocalDate.of(2026, 6, 15), bundle))
    }

    @Test
    fun tier4And5WarnExhaustionPreservesTighterNextDeadline() {
        val nowMs = Instant.parse("2026-12-14T06:00:00Z").toEpochMilli() // Mon 14:00 UTC+8
        val bundle = PolicyBundle(
            rules = listOf(
                rule("r_dq_warn", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("package_id", "com.warn.app")
                    put("weekday_limit_sec", 10)
                    put("weekend_limit_sec", 10)
                    put("action", "warn")
                }),
                rule("r_blk_upcoming", RuleTypes.BLOCKLIST, buildJsonObject {
                    put("package_id", "com.warn.app")
                    put("days_of_week", JsonArray(listOf(JsonPrimitive(1))))
                    put("start_local_time", "14:05")
                    put("end_local_time", "15:00")
                    put("action", "hard_block")
                }),
            ),
        )
        val res = PolicyEvaluator.evaluate(
            bundle,
            EvalInput("com.warn.app", nowMs, timezoneOffsetMin = 480, packageUsedTodaySec = 10L),
        )
        assertEquals(Decision.WARN, res.decision)
        assertEquals(4, res.tier)
        assertEquals(300L, res.nextDeadlineSec)
    }

    @Test
    fun reviewRegressionsH1M1M6M7() {
        val nowMs = Instant.parse("2026-12-14T06:00:00Z").toEpochMilli() // Mon 14:00 UTC+8

        // H1: fail-closed grant matching for empty/blank packages and missing target_type
        val badPayloads = listOf(
            buildJsonObject { put("packages", JsonArray(emptyList())) },
            buildJsonObject { put("packages", JsonArray(listOf(JsonPrimitive("")))) },
            buildJsonObject { put("packages", JsonArray(listOf(JsonPrimitive("   ")))) },
            buildJsonObject { put("target_value", "com.game.a") },
            buildJsonObject { put("target_id", "grp_1") },
        )
        for (payload in badPayloads) {
            val bundle = PolicyBundle(
                rules = listOf(
                    rule("r_blk", RuleTypes.BLOCKLIST, buildJsonObject {
                        put("target", pkgsTarget("com.game.a"))
                        put("action", "soft_block")
                    }),
                ),
                activeGrants = listOf(
                    TemporaryGrant(
                        id = "g1",
                        moduleId = MODULE_ID_APP_USAGE,
                        expiresAt = Instant.ofEpochMilli(nowMs + 3_600_000L).toString(),
                        payload = payload,
                    ),
                ),
            )
            val res = PolicyEvaluator.evaluate(bundle, EvalInput("com.game.a", nowMs, timezoneOffsetMin = 480))
            assertEquals("payload=$payload should fail-closed", Decision.SOFT_BLOCK, res.decision)
            assertEquals(3, res.tier)
        }

        // M1: shared packages quota sums milliseconds before truncating to seconds
        val sharedMsBundle = PolicyBundle(
            rules = listOf(
                rule("r_q", RuleTypes.DAILY_QUOTA, buildJsonObject {
                    put("target", pkgsTarget("com.a", "com.b", "com.c", "com.d", "com.e"))
                    put("quota_mode", "shared")
                    put("weekday_limit_sec", 4)
                    put("weekend_limit_sec", 4)
                    put("action", "hard_block")
                }),
            ),
        )
        val resMs = PolicyEvaluator.evaluate(
            sharedMsBundle,
            EvalInput(
                packageId = "com.a",
                nowUtcMs = nowMs,
                timezoneOffsetMin = 480,
                packageUsedTodayMsMap = mapOf(
                    "com.a" to 900L,
                    "com.b" to 900L,
                    "com.c" to 900L,
                    "com.d" to 900L,
                    "com.e" to 900L,
                ),
            ),
        )
        assertEquals(Decision.HARD_BLOCK, resMs.decision)
        assertEquals(4, resMs.tier)

        // M6: tier 4/5 blocks fold upcoming bypass allowlist nextStartSec
        val t5Bundle = PolicyBundle(
            rules = listOf(
                rule("r_s", RuleTypes.SESSION_LIMIT, buildJsonObject {
                    put("package_id", "com.game.a")
                    put("max_continuous_sec", 60)
                    put("cooldown_sec", 900)
                    put("action", "hard_block")
                }),
                rule("r_allow", RuleTypes.ALLOWLIST, buildJsonObject {
                    put("package_id", "com.game.a")
                    put("days_of_week", JsonArray(listOf(JsonPrimitive(1))))
                    put("start_local_time", "14:05")
                    put("end_local_time", "15:00")
                    put("bypass_quotas", true)
                }, priority = 200),
            ),
        )
        val resT5 = PolicyEvaluator.evaluate(
            t5Bundle,
            EvalInput("com.game.a", nowMs, timezoneOffsetMin = 480, continuousSessionSec = 60L),
        )
        assertEquals(Decision.HARD_BLOCK, resT5.decision)
        assertEquals(5, resT5.tier)
        assertEquals(900L, resT5.cooldownSec)
        assertEquals(300L, resT5.nextDeadlineSec)
    }
}
