import { useNavigate } from 'react-router-dom';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Icon,
  M3ThemeControls,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import { useGuardedRuntime } from '../context/GuardedRuntimeContext.tsx';

export function ModeSelectPage() {
  const navigate = useNavigate();
  const { status, user, group, setActiveRole, purgeGuardianAuthForGuardedMode } = useAppAuth();
  const { paired } = useGuardedRuntime();

  const handleSelectGuardian = () => {
    setActiveRole('guardian');
    if (status === 'authenticated') {
      navigate('/guardian/devices', { replace: true });
    } else {
      navigate('/auth', { replace: true });
    }
  };

  const handleSelectGuarded = () => {
    // STRICT CREDENTIAL ISOLATION: synchronously purge Guardian JWTs before entering Guarded Mode!
    purgeGuardianAuthForGuardedMode();
    navigate(paired ? '/guarded/status' : '/guarded/pair', { replace: true });
  };

  return (
    <div className="yg-auth-shell">
      <div className="yg-auth-topbar">
        <div className="yg-row-gap">
          <M3Icon name="shield" size={28} />
          <span className="m3-type-title-large">YueGuard · Role Selection</span>
        </div>
        <M3ThemeControls compact />
      </div>

      <main className="yg-mode-center yg-stack-lg">
        <div className="yg-stack-xs yg-text-center">
          <h1 className="m3-type-headline-medium">Choose Device Role</h1>
          <p className="m3-type-body-large yg-muted">
            One unified Material Design 3 app powers both Guardian monitoring and Guarded low-power enforcement.
          </p>
        </div>

        <div className="yg-two-col-grid">
          <M3Card variant="filled" padding="lg" className="yg-mode-tile yg-stack-md">
            <div className="yg-mode-icon">
              <M3Icon name="verified_user" size={36} />
            </div>
            <div className="yg-stack-xs">
              <h2 className="m3-type-headline-small">Guardian Mode (管控端)</h2>
              <p className="m3-type-body-medium yg-muted">
                Monitor live presence &amp; kill/interruption alerts, inspect usage analytics, manage app limits &amp; bedtime schedules, approve extra time, and configure extension modules.
              </p>
            </div>
            {user && group && (
              <div className="m3-type-label-medium yg-break">
                Signed in as {user.display_name || user.email} · {group.name}
              </div>
            )}
            <M3Button
              variant="filled"
              size="lg"
              fullWidth
              leadingIcon="devices"
              onClick={handleSelectGuardian}
            >
              Enter Guardian Mode
            </M3Button>
          </M3Card>

          <M3Card variant="filled" padding="lg" className="yg-mode-tile yg-stack-md">
            <div className="yg-mode-icon">
              <M3Icon name="smartphone" size={36} />
            </div>
            <div className="yg-stack-xs">
              <h2 className="m3-type-headline-small">Guarded Mode (被控端)</h2>
              <p className="m3-type-body-medium yg-muted">
                Run local 9-tier offline policy enforcement, strict zero-network Standby quiescence, transparent quota display, offline 8-digit unlock redemption, and PIN-protected exit.
              </p>
            </div>
            <M3Banner
              tone="info"
              message="Entering Guarded Mode immediately purges any local Guardian sign-in tokens from this browser for strict role isolation."
            />
            <M3Button
              variant="tonal"
              size="lg"
              fullWidth
              leadingIcon="shield"
              onClick={handleSelectGuarded}
            >
              {paired ? 'Resume Guarded Mode' : 'Enter Guarded Mode'}
            </M3Button>
          </M3Card>
        </div>
      </main>
    </div>
  );
}
