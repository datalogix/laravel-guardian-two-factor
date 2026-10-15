<tk:page.auth.two-factor
    :method="$method->value"
    code:label="Verification code"
    submit:label="Continue"
    resend:label="Send the code again"
>
    @if (guardian()->shouldRememberTwoFactorDevice())
        <tk:checkbox
            :label="__('Remember this device for :days days', ['days' => guardian()->getTwoFactorRememberForDays()])"
            name="remember_device"
        />
    @endif
</tk:page.auth.two-factor>
