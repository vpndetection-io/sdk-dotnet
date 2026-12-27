namespace VPNDetection;

/// <summary>
/// The licensed dataset downloads, reached through <see cref="VpnDetectionClient.Database"/>.
/// </summary>
/// <remarks>
/// Every organization can download Tor IP, Relay IP and Relay Provider from the start, and the others
/// need a license. Every method here answers <see cref="ErrorKind.Unauthorized"/> for a key without the
/// <c>db.download</c> scope.
/// </remarks>
public sealed class DatabaseApi
{
    // One chunk of a transfer, and therefore the ceiling on what a download of any size costs in
    // memory.
    private const int ChunkBytes = 64 * 1024;

    // The most DownloadBytesAsync reserves from a declared length before the bytes arrive.
    private const int FirstReservation = 64 << 20;

    private readonly WireClient wire;
    private readonly HttpClient transfer;
    private readonly int retries;
    private readonly TimeSpan? timeout;

    internal DatabaseApi(WireClient wire, HttpClient transfer, int retries, TimeSpan? timeout)
    {
        this.wire = wire;
        this.transfer = transfer;
        this.retries = retries;
        this.timeout = timeout;
    }

    /// <summary>
    /// Every database, licensed or not: each one's <c>Standing</c> says which your organization is
    /// licensed for.
    /// </summary>
    /// <remarks>
    /// A license covers a FAMILY while a download names one of its versions, so the IDs
    /// <see cref="DownloadAsync(string, DatabaseFormat, string, CancellationToken)"/> and <see cref="ChecksumsAsync"/> take come from
    /// <see cref="Database.Versions"/>.
    /// </remarks>
    public Task<IReadOnlyList<Database>> ListAsync(CancellationToken cancellationToken = default)
        => Wire.ExecuteAsync(
            retries,
            timeout,
            async ct => (await wire.ListDatabasesAsync(ct).ConfigureAwait(false)).Databases,
            cancellationToken);

    /// <summary>
    /// What is inside one dataset: schema, samples, row count and sizes.
    /// </summary>
    /// <remarks>
    /// Carries <c>Updated</c> and <c>Entries</c>, so it answers whether today's build is worth
    /// fetching without downloading anything.
    /// </remarks>
    public Task<DatabaseMetadata> MetadataAsync(string id, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        return Wire.ExecuteAsync(
            retries, timeout, ct => wire.DatabaseMetadataAsync(id, ct), cancellationToken);
    }

    /// <summary>
    /// The digests of one published file, to verify a download.
    /// </summary>
    /// <remarks>
    /// The whole set is returned rather than one digest: which ones a dataset publishes is the
    /// API's choice, not this library's.
    /// </remarks>
    public Task<DbChecksums> ChecksumsAsync(
        string id, DatabaseFormat format, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        CheckFormat(format);
        return Wire.ExecuteAsync(
            retries,
            timeout,
            async ct => (await wire.DatabaseChecksumAsync(id, format, ct).ConfigureAwait(false)).Checksums,
            cancellationToken);
    }

    /// <summary>Your organization's recent download attempts, newest first.</summary>
    public Task<IReadOnlyList<Download>> DownloadsAsync(
        int? limit = null, CancellationToken cancellationToken = default)
        => Wire.ExecuteAsync(
            retries,
            timeout,
            async ct => (await wire.ListDownloadsAsync(limit, ct).ConfigureAwait(false)).Downloads,
            cancellationToken);

    /// <summary>
    /// The time-limited URL for one dataset file.
    /// </summary>
    /// <remarks>
    /// The API answers <c>302</c> to object storage. The URL is returned rather than the bytes so
    /// the caller decides how to transfer a file that routinely runs to gigabytes; the link
    /// authorizes the START of a transfer, so one already running is not interrupted when it lapses.
    /// </remarks>
    public Task<string> DownloadUrlAsync(
        string id, DatabaseFormat format, CancellationToken cancellationToken = default)
        => DownloadUrlAsync(id, format, null, cancellationToken);

    /// <inheritdoc cref="DownloadUrlAsync(string, DatabaseFormat, CancellationToken)"/>
    /// <param name="id">The dataset's ID.</param>
    /// <param name="format">The file's format.</param>
    /// <param name="options">Which build to fetch; null, the live one.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<string> DownloadUrlAsync(
        string id, DatabaseFormat format, DownloadOptions? options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        CheckFormat(format);
        var build = options?.Build;
        return Wire.ExecuteAsync(retries, timeout, async ct =>
        {
            try
            {
                await wire.DownloadDatabaseAsync(id, format, build, ct).ConfigureAwait(false);
            }
            catch (WireException e) when (e.StatusCode == 302)
            {
                // The generated method treats any non-2xx as a failure, so the SUCCESS case for
                // this endpoint arrives as an exception carrying the Location header.
                var location = LocationOf(e);
                if (string.IsNullOrWhiteSpace(location))
                {
                    // A redirect carrying no link is an answer the client cannot read, so it is
                    // retried as one; an empty Location went back as the link through 7.2.1.
                    throw new ClassifiedException(new VpnDetectionException(
                        ErrorKind.ServerError, "the API redirected without a Location header", 302, null, e));
                }
                return location;
            }
            // ProcessResponse refuses a 2xx from the link; anything else reaching here is no link
            // either.
            throw new ClassifiedException(new VpnDetectionException(
                ErrorKind.ServerError, "expected a redirect to object storage", null, null, null));
        }, cancellationToken);
    }

    /// <summary>
    /// Download one dataset file to <paramref name="path"/>, and answer how many bytes arrived.
    /// </summary>
    /// <remarks>
    /// <para>The bytes land in a neighboring <c>.part</c> file that is renamed on completion, so a
    /// transfer that dies half way leaves nothing that reads as a whole dataset. Nothing beyond a
    /// single chunk is ever held in memory, whatever the dataset weighs.</para>
    /// <para>A failure DURING the transfer arrives as it happened, an <see cref="IOException"/>
    /// rather than a <see cref="VpnDetectionException"/>: a reset socket and a full disk are
    /// different problems, and only one of them is ours.</para>
    /// </remarks>
    public Task<long> DownloadAsync(
        string id, DatabaseFormat format, string path, CancellationToken cancellationToken = default)
        => DownloadAsync(id, format, path, null, cancellationToken);

    /// <inheritdoc cref="DownloadAsync(string, DatabaseFormat, string, CancellationToken)"/>
    /// <param name="id">The dataset's ID.</param>
    /// <param name="format">The file's format.</param>
    /// <param name="path">Where the file lands.</param>
    /// <param name="options">Which build to fetch; null, the live one.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<long> DownloadAsync(
        string id, DatabaseFormat format, string path, DownloadOptions? options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        ArgumentException.ThrowIfNullOrEmpty(path);

        using var response = await FetchAsync(id, format, options, cancellationToken).ConfigureAwait(false);
        var partial = path + ".part";
        try
        {
            long written;
            var file = new FileStream(
                partial, FileMode.Create, FileAccess.Write, FileShare.None, ChunkBytes, useAsync: true);
            await using (file.ConfigureAwait(false))
            {
                written = await CopyAsync(response, file, cancellationToken).ConfigureAwait(false);
            }
            File.Move(partial, path, overwrite: true);
            return written;
        }
        catch
        {
            // The stream is closed by the time this runs, so the half-written file can go. Best
            // effort: the failure a caller needs to see is the one that got us here.
            try
            {
                File.Delete(partial);
            }
            catch (IOException)
            {
            }
            throw;
        }
    }

    /// <summary>Download one dataset file and hand back its bytes.</summary>
    /// <remarks>
    /// <b>This holds the entire file in memory</b>, and the largest files are past what a single array
    /// can hold. Reach for this for a small one, whose bytes go straight into a parser: check its size
    /// with <see cref="MetadataAsync"/> first, and otherwise use
    /// <see cref="DownloadAsync(string, DatabaseFormat, string, CancellationToken)"/>.
    /// </remarks>
    public Task<byte[]> DownloadBytesAsync(
        string id, DatabaseFormat format, CancellationToken cancellationToken = default)
        => DownloadBytesAsync(id, format, null, cancellationToken);

    /// <inheritdoc cref="DownloadBytesAsync(string, DatabaseFormat, CancellationToken)"/>
    /// <param name="id">The dataset's ID.</param>
    /// <param name="format">The file's format.</param>
    /// <param name="options">Which build to fetch; null, the live one.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<byte[]> DownloadBytesAsync(
        string id, DatabaseFormat format, DownloadOptions? options, CancellationToken cancellationToken = default)
    {
        using var response = await FetchAsync(id, format, options, cancellationToken).ConfigureAwait(false);
        var body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using var _ = body.ConfigureAwait(false);

        var declared = response.Content.Headers.ContentLength;
        if (declared > Array.MaxLength)
        {
            // Refused before anything is reserved: `new byte[]` threw a raw OutOfMemoryException
            // for a declared 2147483647 (measured 2026-09-30).
            throw new IOException(
                $"the file declares {declared} bytes, more than one array can hold; use DownloadAsync");
        }
        if (declared is not > 0)
        {
            using var buffer = new MemoryStream();
            await body.CopyToAsync(buffer, ChunkBytes, cancellationToken).ConfigureAwait(false);
            return buffer.ToArray();
        }
        // The declared length is the server's word, so at most FirstReservation is reserved from it
        // before a byte arrives, and the array doubles toward it as bytes do. Capped at the
        // declared length, so the last grow is to the file's own size. A body ending short of it
        // throws, HttpClient's HttpIOException as a rule, never a part-filled array.
        var length = (int)declared.Value;
        var bytes = new byte[Math.Min(length, FirstReservation)];
        var filled = 0;
        while (filled < length)
        {
            if (filled == bytes.Length)
            {
                Array.Resize(ref bytes, (int)Math.Min(length, 2L * bytes.Length));
            }
            var read = await body.ReadAsync(bytes.AsMemory(filled), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException($"the transfer ended after {filled} of {length} bytes");
            }
            filled += read;
        }
        return bytes;
    }

    // Follows the 302 as a SECOND request rather than by loosening the redirect guard: the
    // presigned URL authorizes itself, so forwarding the API key would hand a credential to a host
    // with no business holding it. The key rides WireClient.PrepareRequest, which this request does
    // not go through. Measured: .NET drops Authorization across a cross-host redirect too, so this
    // is belt and braces rather than the only thing standing between the key and object storage.
    private async Task<HttpResponseMessage> FetchAsync(
        string id, DatabaseFormat format, DownloadOptions? options, CancellationToken cancellationToken)
    {
        var url = await DownloadUrlAsync(id, format, options, cancellationToken).ConfigureAwait(false);
        // Judged before anything is asked, so what the HttpClient and its handlers raise stays
        // theirs. It is the server's link, so the server's fault, and neither the message nor a
        // cause quotes it, since it is signed.
        if (!Fetchable(url))
        {
            throw new VpnDetectionException(
                ErrorKind.ServerError, "the API answered with a download link that cannot be fetched", 302);
        }
        return await Wire.ExecuteAsync(retries, timeout, async ct =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            Wire.Name(request);
            // ResponseHeadersRead is load-bearing, not an optimization. Under the default the whole
            // body is read inside SendAsync, so the request timeout covers all of it and a 30
            // second client would abandon any dataset that takes longer than that to move. With
            // headers-only the timeout stops at the response head. Measured both ways.
            var response = await transfer
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
                .ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                return response;
            }
            // Left unread: the status is what separates a lapsed link from a refused one, and
            // nothing bounds the size of an error body. Wrapped so a 5xx is retried: nothing has
            // been written yet, unlike a body that dies part way, which is never fetched again.
            var status = (int)response.StatusCode;
            var retryAfter = Wire.RetryAfterOf(response.Headers);
            response.Dispose();
            throw new ClassifiedException(new VpnDetectionException(
                Wire.KindOf(status, retryAfter),
                $"object storage refused the download link with status {status}",
                status,
                retryAfter));
        }, cancellationToken).ConfigureAwait(false);
    }

    // An http or https URL, or a relative one a borrowed HttpClient resolves against its
    // BaseAddress. A port past 65535 or a bad host does not parse at all.
    private bool Fetchable(string url)
        => Uri.TryCreate(url, UriKind.RelativeOrAbsolute, out var link)
            && (link.IsAbsoluteUri
                ? link.Scheme == Uri.UriSchemeHttp || link.Scheme == Uri.UriSchemeHttps
                : transfer.BaseAddress is not null);

    private static async Task<long> CopyAsync(
        HttpResponseMessage response, Stream destination, CancellationToken cancellationToken)
    {
        var body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using var _ = body.ConfigureAwait(false);

        var buffer = new byte[ChunkBytes];
        long written = 0;
        int read;
        // A transfer that dies mid-body is HttpClient's to notice, and it does: a Content-Length
        // that outruns the socket raises HttpIOException(ResponseEnded) here rather than ending the
        // loop, so a short file cannot reach the rename below. Measured against a server that
        // promises 1000 bytes and sends 10.
        while ((read = await body.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            written += read;
        }
        return written;
    }

    // A format this release was not built with, `new DatabaseFormat("parquet")`, would cost a round
    // trip for the API to refuse it, as `(DatabaseFormat)99` went out as `format=99` through 5.2.2.
    // Refused here, before any request; both downloads reach this through DownloadUrlAsync.
    private static void CheckFormat(DatabaseFormat format)
    {
        ArgumentNullException.ThrowIfNull(format);
        if (!format.IsKnown)
        {
            throw new ArgumentOutOfRangeException(nameof(format), format, "not a published database format");
        }
    }

    private static string? LocationOf(WireException e)
    {
        foreach (var header in e.Headers)
        {
            if (string.Equals(header.Key, "Location", StringComparison.OrdinalIgnoreCase))
            {
                return header.Value?.FirstOrDefault();
            }
        }
        return null;
    }
}
