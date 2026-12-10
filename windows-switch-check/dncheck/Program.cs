// A plain .NET HttpClient with no TLS settings of its own, so the ClientHello
// is whatever Windows' Schannel sends by default for a .NET program.
using System.Runtime.InteropServices;

var uri = args[0];
var outPath = args[1];
Console.WriteLine($"{RuntimeInformation.FrameworkDescription} | {RuntimeInformation.OSDescription}");
using var client = new HttpClient();
try
{
    var body = await client.GetStringAsync(uri);
    File.WriteAllText(outPath, body);
    return 0;
}
catch (Exception e)
{
    File.WriteAllText(outPath, "ERROR: " + e);
    return 1;
}
