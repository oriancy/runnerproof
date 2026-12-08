export const POLAR_ORGANIZATION_ID = "72a6eaf3-66b1-4f2a-aa01-a299d40b95db";
export const POLAR_API_BASE = "https://api.polar.sh/v1/customer-portal/license-keys";
export const LICENSE_PREFIX = "RNPR-";
export const QUARTET_LICENSE_PREFIX = "ORIQ-";
export const ACCEPTED_LICENSE_PREFIXES = [LICENSE_PREFIX, QUARTET_LICENSE_PREFIX] as const;
export const OFFLINE_GRACE_MS = 14 * 24 * 60 * 60 * 1000; // 14 days

export interface StoredLicenseState {
  key: string;
  activationId?: string;
  status: "active" | "granted" | "revoked" | "disabled";
  lastVerifiedAt: number;
  expiresAt?: string | null;
  label?: string;
}

export interface LicenseValidationResult {
  valid: boolean;
  statusCode: number;
  status?: string;
  expiresAt?: string | null;
  reason?: string;
}

export type FetchLike = (
  input: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

function isActiveStatus(status: unknown): boolean {
  return status === "granted" || status === "active";
}

export function isValidKeyFormat(licenseKey: string): boolean {
  const trimmed = licenseKey.trim();
  return (
    trimmed.length >= 12 &&
    ACCEPTED_LICENSE_PREFIXES.some((prefix) =>
      trimmed.toUpperCase().startsWith(prefix),
    ) &&
    /^(?:RNPR|ORIQ)-[A-Z0-9-]{6,}$/i.test(trimmed)
  );
}

export async function validatePolarLicense(
  licenseKey: string,
  activationId?: string,
  fetchFn: FetchLike = fetch as unknown as FetchLike,
): Promise<LicenseValidationResult> {
  const trimmed = licenseKey.trim();
  if (!isValidKeyFormat(trimmed)) {
    return {
      valid: false,
      statusCode: 400,
      reason: `Invalid license key format. Expected prefix ${LICENSE_PREFIX} or ${QUARTET_LICENSE_PREFIX}`,
    };
  }

  const payload: Record<string, string> = {
    key: trimmed,
    organization_id: POLAR_ORGANIZATION_ID,
  };
  if (activationId) {
    payload.activation_id = activationId;
  }

  const res = await fetchFn(`${POLAR_API_BASE}/validate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!res.ok) {
    return {
      valid: false,
      statusCode: res.status,
      reason: `Polar validation returned HTTP ${res.status}`,
    };
  }

  const data = (await res.json()) as {
    status?: string;
    expires_at?: string | null;
    license_key?: { status?: string; expires_at?: string | null };
  };

  const status = data.status ?? data.license_key?.status;
  const expiresAt = data.expires_at ?? data.license_key?.expires_at ?? null;
  const expired = expiresAt ? Date.parse(expiresAt) < Date.now() : false;

  const valid = isActiveStatus(status) && !expired;
  return {
    valid,
    statusCode: res.status,
    status,
    expiresAt,
    reason: valid ? "License active" : expired ? "License expired" : `License status: ${String(status)}`,
  };
}

export async function activatePolarLicense(
  licenseKey: string,
  label: string,
  fetchFn: FetchLike = fetch as unknown as FetchLike,
): Promise<StoredLicenseState> {
  const trimmed = licenseKey.trim();
  if (!isValidKeyFormat(trimmed)) {
    throw new Error(
      `Invalid license key format. Expected prefix ${LICENSE_PREFIX} or ${QUARTET_LICENSE_PREFIX}`,
    );
  }

  const res = await fetchFn(`${POLAR_API_BASE}/activate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      key: trimmed,
      organization_id: POLAR_ORGANIZATION_ID,
      label,
    }),
  });

  if (!res.ok) {
    throw new Error(`Polar license activation failed (HTTP ${res.status}). Check key or seat limit.`);
  }

  const data = (await res.json()) as {
    id?: string;
    status?: string;
    expires_at?: string | null;
    license_key?: { status?: string; expires_at?: string | null };
  };

  const status = data.license_key?.status ?? data.status ?? "granted";
  if (!isActiveStatus(status)) {
    throw new Error(`License key is not active (status: ${String(status)}).`);
  }

  return {
    key: trimmed,
    activationId: data.id,
    status: status === "active" ? "active" : "granted",
    lastVerifiedAt: Date.now(),
    expiresAt: data.license_key?.expires_at ?? data.expires_at ?? null,
    label,
  };
}

export function isWithinOfflineGrace(state: StoredLicenseState, nowMs = Date.now()): boolean {
  if (!isActiveStatus(state.status)) return false;
  if (state.expiresAt && Date.parse(state.expiresAt) < nowMs) return false;
  return nowMs - state.lastVerifiedAt <= OFFLINE_GRACE_MS;
}
