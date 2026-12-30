using System.Net;
using Xunit;

namespace NothingDns.Sdk.Tests;

public sealed class TransportBoundaryTests
{
    private sealed class Reply(HttpContent content) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { Content = content });
    }

    private sealed class Interrupted : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
            => throw new IOException("incomplete body");

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PreserveStatusWhenErrorBodyIsUnreadable(bool interrupted)
    {
        using var http = new HttpClient(new Reply(interrupted
            ? new Interrupted()
            : new StringContent("""{"error":"\uD800"}""")));
        await using var transport = new NothingDnsTransport(httpClient: http);
        var error = await Assert.ThrowsAsync<NothingDnsApiException>(() => transport.GetAsync("/health"));
        Assert.Equal(503, error.StatusCode);
    }
}
