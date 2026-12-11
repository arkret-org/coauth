// Limit the number of active sessions per user.
// Forbid new authorizations when session count exceeds the limit.
permit(principal, action, resource);

forbid(principal, action == Action::"authorize", resource)
when {
    context has session_counts &&
    context.session_counts.total > 10
};
