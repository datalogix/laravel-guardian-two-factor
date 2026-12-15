<div class="space-y-6">
    <x-guardian::slot place="two-factor-challenge.top" />

    <tk:form.section
        :title="__('Two-factor authentication')"
        title:level="1"
        :toast="false"
        :subtitle="match ($method?->value) {
            'email' => __('Enter the code we sent to your email.'),
            'sms' => __('Enter the code we sent by SMS.'),
            default => __('Enter the code from your authenticator app.'),
        }"
    >
        <x-guardian::slot place="two-factor-challenge.before" />

        <div x-data="{ recovery: false }" class="space-y-6">
            <template x-if="! recovery">
                <tk:otp :label="__('Verification code')" name="code" autofocus />
            </template>

            <template x-if="recovery">
                <tk:input
                    :label="__('Recovery code')"
                    name="recovery_code"
                    maxlength="64"
                    autocomplete="off"
                    x-init="$el.focus()"
                />
            </template>

            {{-- The code of the other field is cleared, as the page sends the one filled. --}}
            <tk:button
                variant="ghost"
                x-on:click="
                    recovery = ! recovery;
                    $wire.$set(recovery ? 'code' : 'recovery_code', '', false);
                "
            >
                <span x-show="! recovery">{{ __('Use a recovery code instead') }}</span>
                <span x-show="recovery" x-cloak>{{ __('Use a verification code instead') }}</span>
            </tk:button>
        </div>

        @if ($canRememberDevice)
            <tk:checkbox
                :label="__('Remember this device for :days days', ['days' => $rememberDeviceDays])"
                name="remember_device"
            />
        @endif

        <tk:submit :label="__('Continue')" class="w-full" variant="accent" />

        @if ($method?->requiresDelivery())
            <tk:button :label="__('Send the code again')" action="resend" />
        @endif
    </tk:form.section>

    <x-guardian::slot place="two-factor-challenge.after" />
</div>
