import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  isYueGuardApiError,
  type GroupMemberDetail,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3Divider,
  M3List,
  M3ListItem,
  M3SegmentedButton,
  M3TextField,
  M3ThemeControls,
  useM3Snackbar,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import {
  useGuardianRealtime,
  type GuardianStreamTransport,
} from '../context/GuardianRealtimeContext.tsx';
import { formatDateTime } from '../utils/format.ts';

export function GuardianSettingsPage() {
  const navigate = useNavigate();
  const { client, user, group, logout, updateGroupLocal } = useAppAuth();
  const { transport, switchTransport, connectionStatus } = useGuardianRealtime();
  const { showSnackbar } = useM3Snackbar();

  const [pin, setPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [savingPin, setSavingPin] = useState(false);
  const [pinError, setPinError] = useState<string | null>(null);

  const [members, setMembers] = useState<GroupMemberDetail[]>([]);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviting, setInviting] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);

  const loadGroupDetails = useCallback(async () => {
    if (!group?.id) return;
    try {
      const detail = await client.getGroup(group.id);
      setMembers(detail.members ?? []);
      updateGroupLocal((prev) =>
        prev
          ? {
              ...prev,
              has_protection_pin: detail.has_protection_pin,
              pin_updated_at: detail.pin_updated_at,
            }
          : prev,
      );
    } catch {
      // Ignore transient error.
    }
  }, [client, group?.id, updateGroupLocal]);

  useEffect(() => {
    void loadGroupDetails();
  }, [loadGroupDetails]);

  const handleSavePin = async (e: React.FormEvent) => {
    e.preventDefault();
    setPinError(null);
    const trimmed = pin.trim();
    if (trimmed.length < 4 || trimmed.length > 12) {
      setPinError('Protection PIN must be 4–12 characters with no leading/trailing spaces.');
      return;
    }
    if (trimmed !== confirmPin.trim()) {
      setPinError('PIN entries do not match.');
      return;
    }
    if (!group?.id) return;
    setSavingPin(true);
    try {
      const res = await client.setProtectionPin(group.id, trimmed);
      updateGroupLocal((prev) =>
        prev
          ? {
              ...prev,
              has_protection_pin: res.has_protection_pin,
              pin_updated_at: res.pin_updated_at,
            }
          : prev,
      );
      setPin('');
      setConfirmPin('');
      showSnackbar({ message: 'Guardian Protection PIN saved and synced to active devices.' });
    } catch (err) {
      setPinError(isYueGuardApiError(err) ? `${err.code}: ${err.message}` : 'Failed to save PIN.');
    } finally {
      setSavingPin(false);
    }
  };

  const handleInviteMember = async (e: React.FormEvent) => {
    e.preventDefault();
    setInviteError(null);
    if (!group?.id || !inviteEmail.trim()) return;
    setInviting(true);
    try {
      const added = await client.addGroupMember(group.id, {
        email: inviteEmail.trim(),
        role: 'GUARDIAN',
      });
      setMembers((prev) => [...prev, added]);
      setInviteEmail('');
      showSnackbar({ message: `Added ${added.email} to ${group.name}.` });
    } catch (err) {
      setInviteError(
        isYueGuardApiError(err)
          ? `${err.code}: ${err.message}`
          : 'Failed to add group member (account must already be registered).',
      );
    } finally {
      setInviting(false);
    }
  };

  const handleSignOut = async () => {
    await logout();
    navigate('/auth', { replace: true, state: null });
  };

  return (
    <div className="yg-stack-md">
      {/* Material Design 3 Appearance */}
      <M3Card variant="outlined" padding="md" className="yg-stack-md">
        <div className="yg-stack-xs">
          <h2 className="m3-type-title-medium">Material Design 3 Theme</h2>
          <p className="m3-type-body-small yg-muted">
            Dynamic HCT tonal palettes persisted locally across sessions.
          </p>
        </div>
        <M3ThemeControls showSeeds showSystemOption />
      </M3Card>

      {/* Guardian Protection PIN */}
      <M3Card variant="outlined" padding="md" className="yg-stack-md">
        <div className="yg-row-between yg-wrap-gap">
          <div className="yg-stack-xs yg-minw0">
            <h2 className="m3-type-title-medium">Guardian Protection PIN</h2>
            <p className="m3-type-body-small yg-muted">
              Required on Guarded devices to switch roles or unbind. 3 failed attempts lock verification and fire a critical tamper alert.
            </p>
          </div>
          <M3Chip
            label={group?.has_protection_pin ? 'PIN Active' : 'Not Configured'}
            variant="assist"
            leadingIcon={group?.has_protection_pin ? 'lock' : 'warning'}
          />
        </div>
        {group?.pin_updated_at && (
          <div className="m3-type-body-small yg-muted">
            Last updated: {formatDateTime(group.pin_updated_at)}
          </div>
        )}
        {pinError && <M3Banner tone="error" message={pinError} />}
        <form className="yg-stack-sm" onSubmit={handleSavePin}>
          <div className="yg-form-grid-2">
            <M3TextField
              label={group?.has_protection_pin ? 'New Protection PIN' : 'Set Protection PIN'}
              type="password"
              value={pin}
              onChange={(v) => setPin(v.slice(0, 12))}
              placeholder="4–12 digits/chars"
              required
            />
            <M3TextField
              label="Confirm PIN"
              type="password"
              value={confirmPin}
              onChange={(v) => setConfirmPin(v.slice(0, 12))}
              placeholder="Repeat PIN"
              required
            />
          </div>
          <div className="yg-row-end">
            <M3Button type="submit" variant="filled" leadingIcon="lock" loading={savingPin}>
              {group?.has_protection_pin ? 'Update PIN' : 'Save Protection PIN'}
            </M3Button>
          </div>
        </form>
      </M3Card>

      {/* Guard Group Members */}
      <M3Card variant="outlined" padding="md" className="yg-stack-md yg-minw0">
        <h2 className="m3-type-title-medium yg-break">
          Guard Group Members ({group?.name ?? 'Group'})
        </h2>
        {members.length > 0 ? (
          <M3List divided ariaLabel="Guard group members">
            {members.map((m) => (
              <M3ListItem
                key={m.user_id}
                headline={<span className="yg-break">{m.display_name || m.email}</span>}
                supportingText={<span className="yg-break">{m.email}</span>}
                trailing={<M3Chip label={String(m.role)} variant="assist" />}
              />
            ))}
          </M3List>
        ) : (
          <p className="m3-type-body-small yg-muted">Loading group members...</p>
        )}

        {user?.role === 'OWNER' && (
          <>
            <M3Divider />
            <form className="yg-stack-sm" onSubmit={handleInviteMember}>
              <div className="m3-type-title-small">Add Co-Guardian</div>
              {inviteError && <M3Banner tone="error" message={inviteError} />}
              <div className="yg-row-gap yg-wrap-gap">
                <div className="yg-flex-1 yg-minw0">
                  <M3TextField
                    label="Registered User Email"
                    type="email"
                    value={inviteEmail}
                    onChange={setInviteEmail}
                    placeholder="co-guardian@example.com"
                  />
                </div>
                <M3Button
                  type="submit"
                  variant="tonal"
                  leadingIcon="group"
                  loading={inviting}
                >
                  Add Member
                </M3Button>
              </div>
            </form>
          </>
        )}
      </M3Card>

      {/* Live Transport & Account Actions */}
      <M3Card variant="outlined" padding="md" className="yg-stack-md">
        <div className="yg-row-between yg-wrap-gap">
          <div className="yg-minw0">
            <h2 className="m3-type-title-medium">Realtime Alert Stream</h2>
            <p className="m3-type-body-small yg-muted">
              Status: {connectionStatus} · Primary WebSocket with SSE fallback.
            </p>
          </div>
          <M3SegmentedButton<GuardianStreamTransport>
            ariaLabel="Realtime stream transport"
            value={transport}
            onChange={switchTransport}
            options={[
              { value: 'ws', label: 'WebSocket' },
              { value: 'sse', label: 'SSE' },
            ]}
          />
        </div>

        <M3Divider />

        <div className="yg-row-between yg-wrap-gap">
          <div className="yg-row-gap yg-wrap-gap">
            <M3Button
              variant="tonal"
              leadingIcon="swap_horiz"
              onClick={() => navigate('/mode-select')}
            >
              Switch Role
            </M3Button>
            {user?.is_admin && (
              <a className="yg-admin-link" href="/admin">
                Open Backend Admin Console (/admin)
              </a>
            )}
          </div>
          <M3Button
            variant="outlined"
            tone="error"
            leadingIcon="logout"
            onClick={() => void handleSignOut()}
          >
            Sign Out
          </M3Button>
        </div>
      </M3Card>
    </div>
  );
}
