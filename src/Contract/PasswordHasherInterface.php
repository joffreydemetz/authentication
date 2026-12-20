<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication\Contract;

/**
 * The password hasher ArrayConnector hashes and verifies through.
 */
interface PasswordHasherInterface
{
    /**
     * The hash of $plainPassword, to store.
     */
    public function hash(string $plainPassword): string;

    /**
     * Whether $plainPassword matches the stored $hashedPassword.
     */
    public function verify(string $plainPassword, string $hashedPassword): bool;

    /**
     * Whether a stored hash should be replaced by a fresh one. Nothing in this package
     * calls it: rehashing belongs to the code that writes the users.
     *
     * @deprecated since 3.7.0, removed from the interface in 4.0.0 (an implementation may keep the method)
     */
    public function needsRehash(string $hashedPassword): bool;
}
