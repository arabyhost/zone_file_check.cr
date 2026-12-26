module ZoneFileCheck
  # :nodoc:
  #
  # SPF records (RFC 7208), as far as the zone alone can tell.
  module Spf
    MOST_LOOKUPS = 10
    # Enough to say how bad it is, and an end for a zone made to run in circles.
    STOP_COUNTING = 100
    ASKS          = /\A(?:[+\-~?]?(?:include:(.*)|exists:.*|(?:a|mx|ptr)(?:[:\/].*)?)|redirect=(.*))\z/

    def self.record?(text : String) : Bool
      text.matches?(/\Av=spf1( |\z)/i)
    end

    # How many DNS questions a record asks at least. An include that is in the same zone is
    # followed, any other counts as one. *texts* holds the SPF records of the zone by name, and
    # *seen* the names on the way here, so that a circle ends.
    def self.lookups(text : String, texts : Hash(String, String), seen : Array(String), total = 0) : Int32
      asking(text).each do |target|
        return total if total >= STOP_COUNTING

        total += 1
        inner = texts[target]?
        total = lookups(inner, texts, seen + [target], total) if inner && !seen.includes?(target)
      end
      total
    end

    # For each term that asks DNS the name that it includes, or an empty text. Nothing after “all”
    # is read, and “redirect” counts only where there is no “all”.
    def self.asking(text : String) : Array(String)
      terms = text.downcase.split.skip(1)
      if all = terms.index(&.matches?(/\A[+\-~?]?all\z/))
        terms = terms.first(all).reject(&.starts_with?("redirect="))
      end
      terms.compact_map { |term| ASKS.match(term) }.map { |match| (match[1]? || match[2]? || "").rchop('.') }
    end
  end

  # :nodoc:
  #
  # DMARC records (RFC 9989).
  module Dmarc
    POLICIES = {"none", "quarantine", "reject"}

    def self.record?(text : String) : Bool
      text.matches?(/\A\s*v\s*=\s*dmarc1\b/i)
    end

    # What is wrong with the text of a DMARC record.
    def self.faults(text : String) : Array(String)
      tags = text.split(';').map(&.strip).reject(&.empty?).map(&.split('=', 2).map(&.strip))
      names = tags.map(&.first.downcase)
      unless names.first? == "v" && tags.first.last == "DMARC1"
        return ["Receivers ignore this record. Begin it with v=DMARC1, in exactly these letters."]
      end

      found = tags.compact_map { |tag| fault(tag.first, tag[1]?) }
      names.tally.each { |name, count| found << "“#{name}” is there twice. Keep one." if count > 1 }
      found << "The policy is missing. Add p=none, p=quarantine or p=reject after v=DMARC1." unless names.includes?("p")
      found
    end

    private def self.fault(name : String, value : String?) : String?
      return "“#{name}” has no value. Write it as tag=value, with a semicolon before and after." unless value

      case name.downcase
      when "p", "sp", "np"
        "“#{name}=#{value}” is not a policy. Write none, quarantine or reject." unless value.downcase.in?(POLICIES)
      when "rua", "ruf"
        bare = value.split(',').map(&.strip).find { |address| !address.matches?(/\A[a-z][a-z0-9+.\-]*:/i) }
        "Reports go to an address with mailto: in front. Write #{name}=mailto:#{bare.presence || "dmarc@example.com"}." if bare
      end
    end
  end
end
