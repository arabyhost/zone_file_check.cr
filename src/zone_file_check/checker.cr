module ZoneFileCheck
  # :nodoc:
  #
  # Looks for the mistakes in the records of a zone.
  class Checker
    # DNSSEC records may stand beside a CNAME (RFC 4034).
    BESIDE_CNAME = %w[CNAME RRSIG NSEC NSEC3 KEY SIG]
    TXT_LIMIT    = 255
    # A semicolon that was meant as text: “; p=none”.
    CUT  = /\A;\s*[\w\-]+\s*=/
    IPV4 = /\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\.?\z/
    IPV6 = /\A[0-9a-f:.]*:[0-9a-f:.]*\z/i

    @by_name : Hash(String, Array(Record))
    @found : Array(Finding)

    def initialize(@zone : Zone)
      @by_name = @zone.records.group_by(&.name)
      @found = @zone.findings.dup
    end

    def findings : Array(Finding)
      @zone.records.each do |record|
        names(record)
        mx(record) if record.type == "MX"
      end
      @by_name.each { |name, records| cname(name, records) }
      texts = @zone.records.select { |record| record.type == "TXT" && whole?(record) }
      spf(texts.select { |record| Spf.record?(record.text) })
      dmarc(texts)
      duplicates
      @found.uniq.sort_by! { |finding| {finding.line, finding.code, finding.message} }
    end

    private def add(line, code, message) : Nil
      @found << Finding.new(line, code, message)
    end

    # A name for a message: without the “@” that stands for a zone whose name nobody said.
    private def shown(name) : String
      name.rchop(".@")
    end

    # A name as it can stand in the file.
    private def written(name) : String
      name.ends_with?('@') ? shown(name) : "#{name}."
    end

    private def names(record) : Nil
      name(record.owner, record.owner_origin)
      ZoneFileCheck.name_places(record.type).each do |place|
        next unless value = record.values[place]?
        next name(value, record.origin) unless type = address(value.text)

        advice = if record.type.ends_with?("NAME")
                   "Use an #{type} record for #{value.text}."
                 else
                   "Give #{value.text} a name with an #{type} record, and write that name here."
                 end
        add(value.line, "points-to-address", "#{record.type} points to a name, not to an address. #{advice}")
      end
    end

    # The type of record that holds this address, or nil when it is none.
    private def address(text) : String?
      return "A" if text.matches?(IPV4)

      "AAAA" if text.matches?(IPV6)
    end

    private def name(value, origin) : Nil
      text = value.text
      return not_ascii(value) unless text.ascii_only?
      return if text == Parser::UNKNOWN || text.ends_with?('.')
      return if {origin, @zone.origin}.none? { |zone| ".#{text.downcase}".ends_with?(".#{zone}") }

      add(value.line, "missing-dot", "DNS reads “#{text}” as #{ZoneFileCheck.absolute(text, origin)}. End it with a dot: “#{text}.”")
    end

    private def not_ascii(value) : Nil
      add(value.line, "not-ascii", "DNS holds ASCII only. Write “#{ZoneFileCheck.to_ascii(value.text)}” instead of “#{value.text}”.")
    rescue ArgumentError
      add(value.line, "not-ascii", "DNS holds ASCII only, and “#{value.text}” is too long for its xn-- form. Choose a shorter name.")
    end

    private def mx(record) : Nil
      server = record.target
      if server.nil? || !record.data.first.matches?(/\A[0-9]+\z/)
        return add(record.line, "mx-incomplete", "An MX record needs a number and a name, like “10 mail.example.com.”")
      end

      target = @by_name[server]?.try(&.find { |other| other.type == "CNAME" }).try(&.target)
      return unless target

      add(record.line, "mx-to-cname", "#{shown(server)} is a CNAME, and an MX record must not point to one. Write “#{written(target)}” here, or give #{shown(server)} its own A record.")
    end

    private def cname(name, records) : Nil
      cnames = records.select { |record| record.type == "CNAME" }
      return unless first = cnames.first?

      cnames.reject { |record| record.target == first.target }.each do |record|
        add(record.line, "cname-not-alone", "#{shown(name)} has a CNAME on line #{first.line} already, and only one is allowed. Remove one of them.")
      end
      others = records.map(&.type).uniq! - BESIDE_CNAME
      if others.includes?("SOA")
        add(first.line, "cname-not-alone", "#{shown(name)} is the zone's own name, which has SOA and NS records and cannot have a CNAME. Use A and AAAA records, or the ALIAS type if your provider has it.")
      elsif !others.empty?
        add(first.line, "cname-not-alone", "#{shown(name)} has a CNAME and also #{others.join(", ")}. A CNAME stands alone: keep it or the others.")
      end
    end

    # Reports a TXT record that DNS will not hold as it was meant. True when there is nothing to report.
    private def whole?(record) : Bool
      loose = record.values.any? { |value| !value.quoted? }
      if loose && record.comment.try(&.matches?(CUT))
        add(record.line, "txt-unquoted", "The semicolon starts a comment, so DNS holds only “#{record.data.join(' ')}”. Put the whole text in quotation marks.")
        return false
      elsif loose && record.values.size > 1
        add(record.line, "txt-unquoted", "Without quotation marks the words are joined without spaces. Put the whole text in quotation marks.")
        return false
      end
      long = record.values.select { |value| value.bytes.size > TXT_LIMIT }
      long.each do |value|
        add(value.line, "txt-too-long", "One quoted string holds #{TXT_LIMIT} bytes, and this one has #{value.bytes.size}. Split it into several, each in its own quotation marks.")
      end
      long.empty?
    end

    private def spf(records) : Nil
      only_one(records, "two-spf", "an SPF", "Merge them into one.")
      texts = records.to_h { |record| {record.name, record.text} }
      records.each do |record|
        count = Spf.lookups(record.text, texts, [record.name])
        next if count <= Spf::MOST_LOOKUPS

        add(record.line, "spf-lookups", "This SPF record needs at least #{count} DNS lookups, and receivers reject it after #{Spf::MOST_LOOKUPS}. Remove an include, or write the addresses behind it.")
      end
    end

    private def dmarc(texts) : Nil
      here, elsewhere = texts.partition(&.name.starts_with?("_dmarc."))
      only_one(here.select { |record| Dmarc.record?(record.text) }, "two-dmarc", "a DMARC", "Remove one of them.")
      here.each do |record|
        Dmarc.faults(record.text).each { |message| add(record.line, "dmarc-syntax", message) }
      end
      elsewhere.each do |record|
        # “example.net._report._dmarc” allows reports about example.net, and a wildcard answers for _dmarc too
        next if !Dmarc.record?(record.text) || record.name.includes?("._report._dmarc.") || record.name.starts_with?("*.")

        place = shown("_dmarc.#{record.name.lchop("dmarc.")}")
        add(record.line, "dmarc-place", "Receivers look for DMARC at #{place}, not at #{shown(record.name)}. Move the record there.")
      end
    end

    private def only_one(records, code, kind, advice) : Nil
      records.group_by(&.name).each do |name, same|
        same = same.uniq(&.text)
        same.skip(1).each do |record|
          add(record.line, code, "#{shown(name)} has #{kind} record on line #{same.first.line} already, and receivers use neither when there are two. #{advice}")
        end
      end
    end

    private def duplicates : Nil
      seen = {} of {String, String, Array(String)} => Int32
      @zone.records.each do |record|
        next if record.type == "SOA" # a zone transfer begins and ends with it

        key = {record.name, record.type, content(record)}
        if line = seen[key]?
          add(record.line, "duplicate", "The same #{record.type} record is on line #{line} already. Remove one of them.")
        else
          seen[key] = record.line
        end
      end
    end

    # The data in a form that is equal when the records are.
    private def content(record) : Array(String)
      places = ZoneFileCheck.name_places(record.type)
      record.values.map_with_index do |value, place|
        next String.new(value.bytes) if record.type == "TXT"

        places.includes?(place) ? ZoneFileCheck.absolute(value.text, record.origin) : value.text.downcase
      end
    end
  end
end
