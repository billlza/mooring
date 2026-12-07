classdef RadioLayoutPreviewTest < matlab.unittest.TestCase
% SPDX-License-Identifier: GPL-3.0-or-later
    methods (Test)
        function exportReviewFigures(testCase)
            samples = mooring.readRadioSamples(fixtureFile("radio-samples.csv"));
            events = mooring.readRadioEvents(fixtureFile("radio-events.csv"));
            bands = ["B1"; "B3"; "B7"; "B20"; "n28"; "n78"];
            attached = find(samples.service == "attached");
            testCase.assertGreaterThanOrEqual(numel(attached), numel(bands));
            labels = string(samples.band);
            labels(attached) = bands(1 + mod((0:numel(attached)-1)', numel(bands)));
            samples.band = categorical(labels);
            output = fullfile(getenv("GITHUB_WORKSPACE"), "radio-layout-preview");
            if ~isfolder(output)
                mkdir(output);
            end
            fig = mooring.plotRadio(samples, Events=events, Visible="off");
            testCase.addTeardown(@close, fig);
            fig.Units = "pixels";
            drawnow;
            exportgraphics(fig, fullfile(output, "default.png"), "Resolution", 120);
            fig.Position(3:4) = [1100 950];
            drawnow;
            exportgraphics(fig, fullfile(output, "expanded.png"), "Resolution", 120);
        end
    end
end
