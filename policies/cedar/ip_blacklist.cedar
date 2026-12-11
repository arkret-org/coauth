// Block requests from specific IP addresses.
// Configure blocked_ips in the policy data as a JSON array of IP strings.
permit(principal, action, resource);

forbid(principal, action, resource)
when {
    context.requester has ip_address &&
    context.data.blocked_ips.contains(context.requester.ip_address)
};
