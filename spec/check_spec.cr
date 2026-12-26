require "./spec_helper"

describe "ZoneFileCheck.check" do
  it "finds nothing in good zones" do
    {"good.zone", "cpanel.zone"}.each do |name|
      ZoneFileCheck.check(zone_file(name)).map(&.to_s).should be_empty
    end
  end

  it "finds each mistake of a bad zone on its line" do
    text = zone_file("mistakes.zone")
    expected = [] of {Int32, String}
    text.each_line.with_index(1) do |line, number|
      next unless match = line.match(/; expect: ([a-z, -]+)$/)
      match[1].split(", ") { |code| expected << {number, code} }
    end
    expected.size.should eq 23
    codes(ZoneFileCheck.check(text)).should eq expected
  end

  it "finds the missing dot" do
    expect_mistake "@ MX 10 mail.example.com", 1, "missing-dot", "“mail.example.com” as mail.example.com.example.com. End it with a dot: “mail.example.com.”"
    expect_mistake "www CNAME Example.com", 1, "missing-dot", "example.com.example.com"
    expect_mistake "www.example.com A 192.0.2.1\n A 192.0.2.2", 1, "missing-dot", "www.example.com.example.com"
    expect_mistake "$ORIGIN shop.example.com.\nwww CNAME www.example.com", 2, "missing-dot", "www.example.com.shop.example.com"
    expect_clean "www CNAME myexample.com\nexample.com.au CNAME example.net."
    ZoneFileCheck.check("@ A 192.0.2.1\nwww CNAME @").should be_empty
    codes(ZoneFileCheck.check("www CNAME example.com", origin: "example.com")).should eq [{1, "missing-dot"}]
  end

  it "finds names that are not ASCII" do
    expect_mistake "www CNAME موقع.مصر.", 1, "not-ascii", "Write “xn--4gbrim.xn--wgbh1c.” instead"
    expect_mistake "متجر A 192.0.2.1", 1, "not-ascii", "xn--pgbep1f"
    expect_mistake "#{"م" * 63} A 192.0.2.1", 1, "not-ascii", "too long"
  end

  it "wants a CNAME to stand alone" do
    expect_mistake "www CNAME example.net.\nwww TXT x\nwww A 192.0.2.1", 1, "cname-not-alone", "www.example.com has a CNAME and also TXT, A."
    expect_mistake "www CNAME example.net.\nwww CNAME example.org.", 2, "cname-not-alone", "on line 6 already"
    expect_mistake "@ CNAME example.net.", 1, "cname-not-alone", "zone's own name"
    expect_clean "www CNAME example.net.\nwww RRSIG CNAME 13 3 60 20270101000000 20261201000000 1 example.com. AAAA"
    ZoneFileCheck.check("www CNAME example.net.\nwww A 192.0.2.1").first.message.should start_with "www has a CNAME"
  end

  it "wants an MX record to point to a name with an address" do
    expect_mistake "@ MX 10 192.0.2.1", 1, "points-to-address", "Give 192.0.2.1 a name with an A record"
    expect_mistake "@ MX 10 2001:db8::1", 1, "points-to-address", "AAAA record"
    expect_mistake "www CNAME 192.0.2.1", 1, "points-to-address", "Use an A record for 192.0.2.1."
    expect_mistake "@ MX mail.example.net.", 1, "mx-incomplete", "a number and a name"
    expect_mistake "@ MX 10", 1, "mx-incomplete", "a number and a name"
    expect_mistake "@ MX 10 mail\nmail CNAME host.example.net.", 1, "mx-to-cname", "Write “host.example.net.” here, or give mail.example.com its own A record."
    ZoneFileCheck.check("@ MX 10 mail\nmail CNAME host").first.message.should contain "Write “host” here, or give mail its own"
    expect_clean "@ MX 0 ."
  end

  it "finds the same record twice" do
    expect_mistake "www A 192.0.2.1\nWWW 3600 IN A 192.0.2.1", 2, "duplicate", "on line 6 already"
    expect_mistake "@ MX 10 mail\n@ MX 10 mail.example.com.", 2, "duplicate", "The same MX record"
    expect_mistake %(@ TXT "v=spf1 -all"\n@ TXT "v=spf1 -all"), 2, "duplicate", "The same TXT record"
    expect_clean "www TXT a\nwww TXT A\nwww A 192.0.2.1\nwww A 192.0.2.2"
    soa = "example.com. 60 SOA ns1.example.net. admin.example.com. 1 2 3 4 5\n"
    ZoneFileCheck.check("#{soa}example.com. 60 NS ns1.example.net.\n#{soa}").should be_empty
  end

  it "finds texts that DNS will not hold as they were meant" do
    expect_mistake "_dmarc TXT v=DMARC1; p=none", 1, "txt-unquoted", "DNS holds only “v=DMARC1”"
    expect_mistake "@ TXT v=spf1 mx -all", 1, "txt-unquoted", "joined without spaces"
    expect_mistake %(@ TXT "#{"x" * 256}"), 1, "txt-too-long", "this one has 256"
    expect_mistake %(@ TXT (\n"#{"x" * 255}"\n"#{"م" * 128}" )), 3, "txt-too-long", "this one has 256"
    expect_clean %(@ TXT "#{"\\217" * 255}")
    expect_clean "@ TXT google-site-verification=abc ; from the console"
  end

  it "wants one SPF record for a name" do
    expect_mistake %(@ TXT "v=spf1 mx -all"\n@ TXT "V=SPF1 a -all"), 2, "two-spf", "example.com has an SPF record on line 6 already"
    expect_clean %(@ TXT "v=spf1 mx -all"\nnews TXT "v=spf1 a -all"\n@ TXT "v=spf10")
  end

  it "counts SPF lookups" do
    expect_clean %(@ TXT "v=spf1 #{includes(1..5)} " "#{includes(6..10)} -all")
    expect_mistake %(@ TXT "v=spf1 mx #{includes(1..5)} " "#{includes(6..10)} -all"), 1, "spf-lookups", "at least 11"
    expect_mistake %(@ TXT "v=spf1 a:x.example.net/24 ?mx//64 ptr exists:%{i}.example.net " "#{includes(1..7)} -all"), 1, "spf-lookups", "at least 11"
    inner = %(_spf TXT "v=spf1 #{includes(1..6)} ~all")
    expect_mistake %(@ TXT "v=spf1 a mx exists:x.example.net include:_spf.example.com. include:o.example.net -all"\n#{inner}), 1, "spf-lookups", "at least 11"
    expect_mistake %(@ TXT "v=spf1 a mx exists:x.example.net include:o.example.net redirect=_spf.example.com"\n#{inner}), 1, "spf-lookups", "at least 11"
  end

  it "does not count what SPF does not read" do
    expect_clean %(@ TXT "v=spf1 #{includes(1..6)} -all " "#{includes(7..12)}")
    expect_clean %(@ TXT "v=spf1 #{includes(1..5)} " "#{includes(6..10)} -all redirect=x.example.net")
  end

  it "comes out of SPF records that go in a circle" do
    expect_clean %(@ TXT "v=spf1 include:example.com -all")
    expect_clean %(a TXT "v=spf1 include:b.example.com -all"\nb TXT "v=spf1 include:a.example.com -all")
    wide = (1..20).join('\n') { |number| %(s#{number} TXT "v=spf1 #{"include:s#{number + 1}.example.com " * 9}-all") }
    ZoneFileCheck.check(HEAD + wide).first.message.should contain "at least 100 "
  end

  it "wants DMARC in its place, once" do
    expect_mistake %(@ TXT "v=DMARC1; p=none"), 1, "dmarc-place", "at _dmarc.example.com, not at example.com."
    expect_mistake %(dmarc TXT "v=DMARC1; p=none"), 1, "dmarc-place", "at _dmarc.example.com, not at dmarc.example.com."
    ZoneFileCheck.check(%(@ TXT "v=DMARC1; p=none")).first.message.should contain "at _dmarc, not at @."
    expect_clean %(example.org._report._dmarc TXT "v=DMARC1;"\n* TXT "v=DMARC1; p=reject")
    expect_mistake %(_dmarc TXT "v=DMARC1; p=none"\n_dmarc TXT "v=DMARC1; p=reject"), 2, "two-dmarc", "has a DMARC record on line 6 already"
  end

  it "reads DMARC records" do
    expect_clean %(_dmarc TXT "v=DMARC1; p=reject; sp=none; np=Reject; adkim=s; fo=1:d:s; t=y; rua=mailto:a@example.com!10m,mailto:b@example.net;")
    expect_clean %(_dmarc TXT "V = DMARC1;p=none")
    {
      "v=dmarc1; p=none"                                          => "in exactly these letters",
      "p=none; v=DMARC1"                                          => "Begin it with v=DMARC1",
      "v=DMARC1; p=block"                                         => "“p=block” is not a policy",
      "v=DMARC1; p=none; P=reject"                                => "“p” is there twice",
      "v=DMARC1; p=none; sp none"                                 => "“sp none” has no value",
      "v=DMARC1; sp=none"                                         => "The policy is missing",
      "v=DMARC1; p=none; rua=mailto:a@example.com, b@example.com" => "Write rua=mailto:b@example.com.",
      "v=DMARC1; p=none; ruf="                                    => "Write ruf=mailto:",
    }.each { |text, words| expect_mistake %(_dmarc TXT "#{text}"), 1, "dmarc-syntax", words }
  end
end
