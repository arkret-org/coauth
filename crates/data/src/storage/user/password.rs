use coauth_data::{Clock, Password, User};
use rand_core::RngCore;

use crate::repository_impl;

repository_impl! {
    /// A [`UserPasswordRepository`] helps interacting with [`Password`] saved in
    /// the storage backend
    pub trait UserPasswordRepository {
        /// The error type returned by the repository
        type Error;

        /// Get the active password for a user
        ///
        /// Returns `None` if the user has no password set
        ///
        /// # Parameters
        ///
        /// * `user`: The user to get the password for
        ///
        /// # Errors
        ///
        /// Returns [`Self::Error`] if underlying repository fails
        async fn active(&mut self, user: &User) -> Result<Option<Password>, Self::Error>;

        /// Upgrade the exact verified password hash in place. A hash changed by
        /// another transaction is left intact.
        async fn rehash(
            &mut self,
            verified: &Password,
            version: u16,
            hashed_password: String,
        ) -> Result<(), Self::Error>;

        /// Set a new password for a user
        ///
        /// Returns the newly created [`Password`]
        ///
        /// # Parameters
        ///
        /// * `rng`: The random number generator to use
        /// * `clock`: The clock used to generate timestamps
        /// * `user`: The user to set the password for
        /// * `version`: The version of the hashing scheme used
        /// * `hashed_password`: The hashed password
        ///
        /// # Errors
        ///
        /// Returns [`Self::Error`] if underlying repository fails
        async fn add(
            &mut self,
            rng: &mut (dyn RngCore + Send),
            clock: &dyn Clock,
            user: &User,
            version: u16,
            hashed_password: String,
        ) -> Result<Password, Self::Error>;
    }
}
