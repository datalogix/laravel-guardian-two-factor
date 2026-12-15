interface HumanTime {
    ago: string;
    at: string;
}

export type TwoFactorMethod = "totp" | "email" | "sms";

export interface TrustedDevice {
    id: number;
    name: string | null;
    ip_address: string | null;
    last_used_at: string | null;
    last_used: HumanTime | null;
    revokeUrl: string;
}
