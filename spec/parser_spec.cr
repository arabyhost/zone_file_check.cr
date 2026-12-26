require "./spec_helper"

private def records(text, origin = nil)
  ZoneFileCheck.parse(text, origin).records
end

describe "ZoneFileCheck.parse" do
  it "reads a whole zone" do
    zone = ZoneFileCheck.parse(zone_file("good.zone"))
    zone.findings.should be_empty
    zone.origin.should eq "example.com"
    zone.records.size.should eq 19
    zone.records.first(8).map(&.name).uniq!.should eq ["example.com"]
    soa = zone.records.first
    {soa.type, soa.ttl, soa.line}.should eq({"SOA", 3600, 4})
    soa.data.should eq %w[ns1.example.net. hostmaster.example.com. 2026122301 4h 1h 2w 1h]
    soa.comment.should eq "; serial"
    soa.values[2].line.should eq 5
  end

  it "gives full names and targets" do
    zone = records(zone_file("good.zone"))
    zone.select { |record| record.type == "MX" }.map(&.target).should eq %w[mail.example.com mail.example.net]
    zone.find! { |record| record.type == "SRV" }.target.should eq "sip.example.net"
    zone.find! { |record| record.type == "A" }.target.should be_nil
    zone.find! { |record| record.name == "note.example.com" }.text.should eq %(a semicolon ; inside a textand a "second" piece)
  end

  it "reads escapes" do
    records(%q(a. TXT "\065\.B")).first.text.should eq "A.B"
    records(%q(a. TXT "\217\133\216\181\216\177")).first.text.should eq "مصر"
  end

  it "reads lifetimes and classes in any order" do
    text = "$TTL 1h30m\na. A 192.0.2.1\nb. 2D IN A 192.0.2.1\nc. IN 60 A 192.0.2.1\nd. in a 192.0.2.1\n"
    records(text).map(&.ttl).should eq [5400, 172_800, 60, 5400]
    records("a. A 192.0.2.1\nb. 60 A 192.0.2.1\nc. A 192.0.2.1").map(&.ttl).should eq [nil, 60, 60]
  end

  it "knows what a name belongs to" do
    text = "$ORIGIN example.com.\nwww A 192.0.2.1\n$ORIGIN shop.example.com.\n  TXT x\n@ TXT y\n"
    records(text).map(&.name).should eq %w[www.example.com www.example.com shop.example.com]
    records("@ A 192.0.2.1\nwww A 192.0.2.1", "Example.com.").map(&.name).should eq %w[example.com www.example.com]
    records("@ A 192.0.2.1\nwww A 192.0.2.1").map(&.name).should eq %w[@ www.@]
    records("$ORIGIN a.example.\n$ORIGIN b\n@ A 192.0.2.1").map(&.name).should eq %w[b.a.example]
    ZoneFileCheck.parse("example.com. 60 IN SOA a. b. 1 2 3 4 5\n").origin.should eq "example.com"
  end

  it "reads Windows line ends, a byte order mark and broken UTF-8" do
    text = "\uFEFF" + "#{HEAD}mail IN A 192.0.2.1\n@ IN TXT \"v=spf1 -all\"\n".gsub("\n", "\r\n")
    ZoneFileCheck.check(text).should be_empty
    records(text).last.text.should eq "v=spf1 -all"
    ZoneFileCheck.check(String.new(Bytes[0x61, 0x2e, 0x20, 0x54, 0x58, 0x54, 0x20, 0xff])).should be_empty
    ZoneFileCheck.check(%q(a. TXT "\255")).should be_empty
  end

  it "says what cannot be read" do
    expect_mistake "www A 192.0.2.1 )", 1, "syntax", "closes nothing"
    expect_mistake "www TXT (\n \"one\"", 1, "syntax", "never closed"
    expect_mistake %(www TXT "one\nmail A 192.0.2.1), 1, "syntax", "closing quotation mark"
    expect_mistake "www IN ADRESS 192.0.2.1", 1, "syntax", "“ADRESS” is not a record type."
    expect_mistake " www IN A 192.0.2.1", 1, "syntax", "remove it if this is a name"
    expect_mistake "www IN", 1, "syntax", "type is missing"
    expect_mistake "www IN A", 1, "syntax", "Nothing follows"
    expect_mistake "$ORGIN example.com.", 1, "syntax", "$ORGIN"
    expect_mistake "$TTL soon", 1, "syntax", "$TTL"
    expect_mistake "$ORIGIN", 1, "syntax", "$ORIGIN"
    expect_mistake "www ٣ A 192.0.2.1", 1, "syntax", "“٣” is not a record type."
    expect_clean "www IN TYPE65280 \\# 4 0A000001\n$INCLUDE other.zone\n$GENERATE 1-5 host$ A 192.0.2.$"
    ZoneFileCheck.check("  A 192.0.2.1").first.message.should contain "there is none"
  end

  it "survives every cut" do
    odd = %(\n\\ "\\\n( ) ;\n$ORIGIN\n@\n@ TXT ""\n@ CAA 0\n@ SRV\n@ SOA\n_dmarc TXT ";;=;"\n_dmarc TXT "="\n_dmarc TXT ""\n.. A .\n@ MX 1 ..\n@ MX .\n@ IN SPF\nمتجر A مصر\n)
    raw = (zone_file("good.zone") + odd).to_slice
    0.step(to: raw.size, by: 3, exclusive: true) do |place|
      ZoneFileCheck.check(String.new(raw[0, place]))
      ZoneFileCheck.check(String.new(raw[place..]))
    end
  end
end
