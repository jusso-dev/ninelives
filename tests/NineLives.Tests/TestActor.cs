using NineLives.Core.Models;

namespace NineLives.Tests;

internal static class TestActor
{
    public static AuditActor Named(string name) => new(name, NineLivesRoles.DetonationOperator, "SAML2", "203.0.113.7");
}
