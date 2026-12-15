<?php

namespace Datalogix\GuardianTwoFactor\Tests\Fixtures;

/**
 * Stands in for the VonageMessage of laravel/vonage-notification-channel, which isn't installed.
 */
class FakeVonageMessage
{
    public string $content = '';

    public function content(string $content): static
    {
        $this->content = $content;

        return $this;
    }
}
