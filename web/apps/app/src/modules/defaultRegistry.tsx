import { M3Card, M3LinearProgress } from '@yueguard/m3';
import { AppUsageAnalyticsPanel } from './AppUsageAnalyticsPanel.tsx';
import { AppUsagePolicyPanel } from './AppUsagePolicyPanel.tsx';
import { ClientModuleRegistry } from './registry.tsx';
import { formatDurationSec } from '../utils/format.ts';

export function createDefaultClientModuleRegistry(): ClientModuleRegistry {
  const registry = new ClientModuleRegistry();

  registry.register({
    id: 'app_usage',
    icon: 'apps',
    summaryLabel: 'App Usage & Quotas',
    renderAnalyticsPanel: ({ client, deviceId, lastUsageUpdatedAt }) => (
      <AppUsageAnalyticsPanel
        client={client}
        deviceId={deviceId}
        lastUsageUpdatedAt={lastUsageUpdatedAt}
      />
    ),
    renderPolicyPanel: ({ client, deviceId, groupId, policyBundle, policyEtag, onPolicyMutated }) => (
      <AppUsagePolicyPanel
        client={client}
        deviceId={deviceId}
        groupId={groupId}
        policyBundle={policyBundle}
        policyEtag={policyEtag}
        onPolicyMutated={onPolicyMutated}
      />
    ),
    renderGuardedWidget: ({ policyBundle, dailyUsedByAppSec }) => {
      const totalUsedSec = Object.values(dailyUsedByAppSec).reduce((acc, v) => acc + v, 0);
      const quotaRuleCount = (policyBundle?.rules ?? []).filter(
        (r) => r.enabled && r.module_id === 'app_usage',
      ).length;
      return (
        <M3Card variant="filled" padding="md" className="yg-stack-xs">
          <div className="yg-row-between yg-wrap-gap">
            <span className="m3-type-title-small">App Usage Guard Module</span>
            <span className="m3-type-label-medium">{quotaRuleCount} active rules</span>
          </div>
          <div className="m3-type-body-small yg-muted">
            Recorded locally today: {formatDurationSec(totalUsedSec)}
          </div>
          <M3LinearProgress
            value={Math.min(100, Math.round((totalUsedSec / 3600) * 100))}
            max={100}
            tone="primary"
            ariaLabel="Daily usage overview"
          />
        </M3Card>
      );
    },
  });

  return registry;
}
