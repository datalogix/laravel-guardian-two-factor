<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use PHPUnit\Framework\Attributes\Group;

#[Group('inertia')]
class PageTranslationsTest extends InertiaTestCase
{
    public function test_the_pages_get_their_lines_in_the_language_of_the_request(): void
    {
        app()->setLocale('pt_BR');

        $translations = $this->inertiaGet('/login')->json('props.translations');

        $this->assertSame('Entrar', $translations['Sign in']);
        $this->assertSame('Lembrar deste dispositivo por :days dias', $translations['Remember this device for :days days']);
    }

    public function test_only_the_lines_the_pages_show_are_sent(): void
    {
        app()->setLocale('pt_BR');

        $translations = $this->inertiaGet('/login')->json('props.translations');

        $this->assertArrayHasKey('Sign in', $translations);
        // A line of the e-mails, which no page shows.
        $this->assertArrayNotHasKey('Your two-factor authentication code', $translations);
    }
}
