{{-- The code field is shown while there is a secret: an e-mail or SMS setup shows none, but is pending all the same. --}}
<tk:page.auth.two-factor-setup
    :$enabled
    :method="$method->value"
    :secret="$secret ?? $pending"
    :$uri
    :qr-svg="$qrSvg"
    :secret-unreadable="$secretUnreadable"
    :can-disable="$canDisable"
    :awaiting-continue="$awaitingContinueAfterSetup"
    :recovery-codes="$recoveryCodes"
    :recovery-codes-count="$recoveryCodesCount"
    :can-manage-recovery-codes="$canManageRecoveryCodes"
    :trusted-devices="$trustedDevices"
    title="Two-factor authentication"
    qr:secret:label:label="Secret"
    qr:uri:label:label="OTPAuth URI"
/>
