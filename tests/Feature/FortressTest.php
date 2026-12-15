<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Framework\Livewire\Layout;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

test('the account pages get the account layout once logged in', function () {
    $fortress = Fortress::make()->plugin(TwoFactorPlugin::make())->layout(Layout::Split)->authenticatedLayout('layouts.app');

    expect($fortress->getLayoutForPage('two-factor-setup'))->toBe('layouts.app');
    expect($fortress->getLayoutForPage('two-factor-setup', isAuthenticated: false))->toBe(Layout::Split->value);
    expect($fortress->getLayoutForPage('login'))->toBe(Layout::Split->value);

    $fortress->layoutForPage('two-factor-setup', Layout::Simple);

    expect($fortress->getLayoutForPage('two-factor-setup'))->toBe(Layout::Simple->value);
});

test('a preset keeps what was configured before it', function () {
    $fortress = Fortress::make()->id('shop')->default()->login(routeSlug: 'log-in')->plugin(TwoFactorPlugin::make(method: 'email'))->product();

    expect($fortress->isDefault())->toBeTrue();
    expect($fortress->getLoginFeature()->getRouteSlug())->toBe('/log-in');
    expect(TwoFactorPlugin::for($fortress)->getTwoFactorMethod())->toBe(TwoFactorMethod::Email);
});

test('codes by e-mail make the fortress send e-mails', function () {
    expect(Fortress::make()->id('app')->plugin(TwoFactorPlugin::make(method: 'email'))->sendsEmails())->toBeTrue();
    expect(Fortress::make()->id('app')->plugin(TwoFactorPlugin::make(method: 'sms'))->sendsEmails())->toBeFalse();
    expect(Fortress::make()->id('app')->plugin(TwoFactorPlugin::make(method: 'email', twoFactorChallenge: false, twoFactorSetup: false))->sendsEmails())->toBeFalse();
});

test('two-factor challenge and setup layouts are scoped independently', function () {
    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(
        twoFactorChallengeLayout: Layout::Split,
        twoFactorSetupLayout: Layout::Simple,
    ));

    expect($fortress->getLayoutForPage('two-factor-challenge'))->toBe(Layout::Split->value);
    expect($fortress->getLayoutForPage('two-factor-setup'))->toBe(Layout::Simple->value);
});
