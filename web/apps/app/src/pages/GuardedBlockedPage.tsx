import { useNavigate } from 'react-router-dom';
import { M3Card } from '@yueguard/m3';
import { BlockShieldContent } from '../components/BlockShieldModal.tsx';
import { useGuardedRuntime, type BlockShieldState } from '../context/GuardedRuntimeContext.tsx';

export function GuardedBlockedPage() {
  const navigate = useNavigate();
  const { blockShield, state, activeAppPkg, stopActiveApp, lastDecision } = useGuardedRuntime();

  const fallbackPkg = activeAppPkg ?? state.installedApps[0]?.package_id ?? 'com.demo.game';
  const appInfo = state.installedApps.find((a) => a.package_id === fallbackPkg);

  const shield: BlockShieldState = blockShield ?? {
    packageId: fallbackPkg,
    displayName: appInfo?.display_name ?? fallbackPkg,
    category: appInfo?.category ?? 'other',
    decision: lastDecision?.decision === 'SOFT_BLOCK' ? 'SOFT_BLOCK' : 'HARD_BLOCK',
    ruleId: lastDecision?.ruleId ?? '',
    ruleType: lastDecision?.ruleType || 'daily_quota',
    reason: lastDecision?.reason || 'daily_quota_exhausted',
  };

  return (
    <M3Card variant="elevated" padding="lg" className="yg-stack-md">
      <h2 className="m3-type-headline-small">Time Limit Reached</h2>
      <BlockShieldContent
        shield={shield}
        onReturnHome={() => {
          stopActiveApp('policy_blocked');
          navigate('/guarded/status', { replace: true });
        }}
      />
    </M3Card>
  );
}
