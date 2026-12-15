@php
    // tk:phone starts on a country by its two-letter code: the one of the locale when it has the calling code
    // numbers are taken as from, otherwise the main country of that code.
    $phoneCountryCode = \Datalogix\GuardianTwoFactor\TwoFactorPlugin::get()->getTwoFactorPhoneCountryCode();
    $phoneCountries = collect(TALLKit::countries())->where('dial', $phoneCountryCode)->keys();
    $localeCountry = strtolower(Str::afterLast(str_replace('-', '_', app()->getLocale()), '_'));
    $phoneCountry = $phoneCountries->contains($localeCountry)
        ? $localeCountry
        : (['1' => 'us', '7' => 'ru', '39' => 'it', '44' => 'gb'][$phoneCountryCode] ?? $phoneCountries->first());
@endphp
<div class="space-y-6">
    <x-guardian::slot place="two-factor-setup.top" />

    <tk:section
        :title="__('Two-factor authentication')"
        title:level="1"
        :subtitle="$enabled
            ? __('Two-factor authentication is enabled for your account.')
            : __('Two-factor authentication is disabled.')"
        :separator="false"
    >
        <tk:alert.session />

        <x-guardian::slot place="two-factor-setup.before" />

        @if ($secretUnreadable)
            <tk:alert
                type="danger"
                :message="__(
                    'We could not verify your two-factor secret. Please disable and set up two-factor authentication again.',
                )"
            />
        @endif

        @if ($enabled)
            @if ($maskedPhone && ! $awaitingContinueAfterSetup)
                <tk:text :label="__('The codes are sent by SMS to :phone.', ['phone' => $maskedPhone])" />

                {{-- An e-mail or SMS setup shows no secret, but is pending all the same. --}}
                @if ($pending)
                    <tk:text :label="__('We sent a 6-digit verification code to the new number. Enter it below to use it.')" />

                    <tk:form action="enable" :submit:label="__('Use this number')" :alert="false" :toast="false">
                        <tk:otp :label="__('Verification code')" name="code" autofocus />
                    </tk:form>
                @else
                    <tk:form action="changePhone" :submit:label="__('Change number')" :alert="false" :toast="false">
                        <tk:phone :label="__('New mobile number')" wire:model="phone" :country="$phoneCountry" />
                    </tk:form>
                @endif
            @endif

            @if ($canDisable && ! $awaitingContinueAfterSetup)
                <tk:button
                    action="disable"
                    variant="danger"
                    :label="__('Disable two-factor')"
                    :confirm="__('Disable two-factor authentication?')"
                />
            @endif

            @if (count($recoveryCodes) > 0)
                <tk:separator />
                <div class="space-y-2">
                    <tk:heading level="2" size="sm" :label="__('Recovery codes')" />
                    <tk:text
                        :label="__(
                            'Store them safely: each one can be used once if you lose access to your authenticator.',
                        )"
                    />
                    <tk:list :items="$recoveryCodes" marker="none" class="font-mono" />
                    <tk:copyable :label="__('Copy codes')" :content="implode(PHP_EOL, $recoveryCodes)" />
                </div>
            @elseif ($canManageRecoveryCodes)
                <tk:separator />
                <tk:text :label="__('Recovery codes are configured for your account (:count available).', ['count' => $recoveryCodesCount])" />
            @endif

            @if ($awaitingContinueAfterSetup)
                <tk:button action="continueAfterSetup" :label="__('Continue')" />
            @elseif (count($recoveryCodes) > 0 || $canManageRecoveryCodes)
                <tk:button action="regenerateRecoveryCodes" :label="__('Regenerate recovery codes')" />
            @endif

            @if (count($trustedDevices) > 0)
                <tk:separator />
                <tk:heading level="2" size="sm" :label="__('Trusted devices')" />
                <x-guardian::devices
                    :items="$trustedDevices"
                    revoke="revokeTrustedDevice"
                    revoke-all="revokeAllTrustedDevices"
                    :revoke-label="__('Revoke')"
                    :revoke-all-label="__('Revoke all trusted devices')"
                    :revoke-confirm="__('Revoke this device?')"
                    :revoke-all-confirm="__('Revoke all trusted devices?')"
                />
            @endif
        @else
            @if ($asksForPhone && ! $pending)
                <tk:form action="prepare" :submit:label="__('Send code')" :alert="false" :toast="false">
                    <tk:phone :label="__('Mobile number')" wire:model="phone" :country="$phoneCountry" />
                </tk:form>
            @elseif (! $asksForPhone && ! $pending)
                <tk:button action="prepare" :label="__('Generate setup secret')" />
            @endif

            {{-- The code field is shown while there is a setup: an e-mail or SMS one shows no secret, but is pending all the same. --}}
            @if ($pending)
                <div class="space-y-6">
                    <tk:separator />

                    @if ($method?->requiresDelivery())
                        <tk:text
                            :label="$method->value === 'sms'
                                ? __('We sent a 6-digit verification code by SMS. Enter it below to enable two-factor authentication.')
                                : __('We sent a 6-digit verification code to your email. Enter it below to enable two-factor authentication.')"
                        />
                    @else
                        <tk:text
                            :label="__(
                                'Scan the QR code with your authenticator app, or enter the secret by hand, then type the code it shows.',
                            )"
                        />

                        @if ($qrSvg)
                            <div
                                class="mx-auto w-fit"
                                role="img"
                                aria-label="{{ __('QR code for authenticator app setup') }}"
                            >
                                {!! $qrSvg !!}
                            </div>
                        @endif

                        <div class="grid gap-6 md:grid-cols-2">
                            @if ($secret)
                                <tk:code
                                    :code="$secret"
                                    :highlight="false"
                                    :title="__('Secret')"
                                    :copyable="__('Copy secret')"
                                    highlight:class="break-all whitespace-pre-wrap"
                                />
                            @endif

                            @if ($uri)
                                <tk:code
                                    :code="$uri"
                                    :highlight="false"
                                    :title="__('OTPAuth URI')"
                                    :copyable="__('Copy URI')"
                                    highlight:class="break-all whitespace-pre-wrap"
                                />
                            @endif
                        </div>
                    @endif

                    <tk:form action="enable" :submit:label="__('Enable two-factor')" :alert="false" :toast="false">
                        <tk:otp :label="__('Verification code')" name="code" autofocus />
                    </tk:form>

                    {{-- Still offered: a new secret, or the code sent again when it didn't arrive. --}}
                    <tk:button
                        action="prepare"
                        :label="$method?->requiresDelivery() ? __('Send the code again') : __('Generate setup secret')"
                    />
                </div>
            @endif
        @endif
    </tk:section>

    <x-guardian::slot place="two-factor-setup.after" />
</div>
