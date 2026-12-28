require 'spec_helper'
require 'ostruct'
require 'tempfile'

describe 'Burp upload plugin' do
  describe Dradis::Plugins::Burp::Html::Importer do
    before(:each) do
      # Stub mappings service
      allow(Dradis::Plugins::MappingService).to receive(:new).and_return(
        StubbedMappingService.new
      )

      # Init services
      plugin = Dradis::Plugins::Burp::Html

      @content_service = Dradis::Plugins::ContentService::Base.new(
        logger: Logger.new(STDOUT),
        plugin: plugin
      )

      @importer = plugin::Importer.new(
        content_service: @content_service,
      )

      # Stub dradis-plugins methods
      #
      # They return their argument hashes as objects mimicking
      # Nodes, Issues, etc
      allow(@content_service).to receive(:create_node) do |args|
        obj = OpenStruct.new(args)
        obj.define_singleton_method(:set_property) { |_, __| }
        obj
      end
      allow(@content_service).to receive(:create_issue) do |args|
        OpenStruct.new(args)
      end
      allow(@content_service).to receive(:create_evidence) do |args|
        OpenStruct.new(args)
      end
    end

    it 'creates nodes, issues, and evidence as needed' do
      # Host node
      #
      # create_node should be called once for each issue in the xml,
      # but ContentService knows it's already created and NOOPs
      expect(@content_service).to receive(:create_node)
      .with(hash_including label: 'github.com/dradis/dradis-burp')
      .exactly(1).times

      # # create_issue should be called once for each issue in the xml
      expect(@content_service).to receive(:create_issue) do |args|
        expect(args[:text]).to include("Strict transport security not enforced")
        expect(args[:text]).to include('*application*', '@Wi-Fi@')
        expect(args[:id]).to eq(16777984)
        OpenStruct.new(args)
      end.once
      
      expect(@content_service).to receive(:create_evidence) do |args|
        expect(args[:content]).to include('Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8')
        expect(args[:content]).to include("http://1.1.1.1/dradis/sessions")
        expect(args[:issue].text).to include("Strict transport security not enforced")
        expect(args[:issue].text).to include('*application*', '@Wi-Fi@')
        expect(args[:node].label).to eq('github.com/dradis/dradis-burp')
      end.once

      # Run the import
      @importer.import(file: 'spec/fixtures/files/burp.html')
    end

    context 'with multiple issues and evidence' do
      def import_html(body)
        issues   = []
        evidence = []

        allow(@importer.mapping_service).to receive(:apply_mapping) { |args| args[:data].to_s }
        allow(@content_service).to receive(:create_issue) do |args|
          issues << args[:text]
          args[:id]
        end
        allow(@content_service).to receive(:create_evidence) do |args|
          evidence << [args[:issue], args[:node].label, args[:content]]
        end

        Tempfile.create('burp') do |file|
          file.write("<html><body><div>#{body}</div></body></html>")
          file.flush
          @importer.import(file: file.path)
        end

        [issues, evidence]
      end

      def issue_html(id)
        %(<span class="BODH0" id="#{id}">Issue #{id}</span><p>issue-body-#{id}</p>)
      end

      def evidence_html(id)
        %(<span class="BODH1" id="#{id}">Evidence</span>) +
          %(<table><tr><td>Host:</td><td>https://host-#{id}</td></tr></table><p>evidence-body-#{id}</p>)
      end

      def bodies(html)
        html.scan(/(?:issue|evidence)-body-[\d.]+/)
      end

      it 'splits the report at the issue and evidence boundaries' do
        issues, evidence = import_html(
          issue_html(1) + evidence_html('1.1') + evidence_html('1.2') +
          issue_html(2) + evidence_html('2.1')
        )

        expect(issues.map { |html| bodies(html) }).to eq([
          %w[issue-body-1 evidence-body-1.1 evidence-body-1.2],
          %w[issue-body-2 evidence-body-2.1]
        ])
        expect(evidence.map { |issue, host, html| [issue, host, bodies(html)] }).to eq([
          ['Issue 1', 'host-1.1', %w[evidence-body-1.1]],
          ['Issue 1', 'host-1.2', %w[evidence-body-1.2]],
          ['Issue 2', 'host-2.1', %w[evidence-body-2.1]]
        ])
      end

      it 'runs to the end of the report when the next issue is missing' do
        issues, = import_html(
          issue_html(1) + evidence_html('1.1') + issue_html(3) + evidence_html('3.1')
        )

        expect(issues.map { |html| bodies(html) }).to eq([
          %w[issue-body-1 evidence-body-1.1 issue-body-3 evidence-body-3.1],
          %w[issue-body-3 evidence-body-3.1]
        ])
      end

      it 'falls back to XPath when span IDs are duplicated' do
        issues, = import_html(
          issue_html(1) + evidence_html('1.1') +
          issue_html(2) + evidence_html('2.1') + issue_html(2)
        )

        expect(bodies(issues.first)).to eq(
          %w[issue-body-1 evidence-body-1.1 issue-body-2 evidence-body-2.1]
        )
      end
    end
  end
end
